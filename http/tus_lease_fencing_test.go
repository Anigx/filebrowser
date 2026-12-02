package fbhttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// fencingUploadCache stands in for the Redis-backed cache: it can revoke the
// lease on demand, which lets a test take the lease away while a PATCH is
// already streaming its body.
type fencingUploadCache struct {
	*memoryUploadCache
	mu   sync.Mutex
	lost bool
}

func (c *fencingUploadCache) WithLease(_ context.Context, _ string, fn func(uploadFence) error) error {
	return fn(func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lost {
			return errUploadLeaseLost
		}
		return nil
	})
}

func (c *fencingUploadCache) steal() {
	c.mu.Lock()
	c.lost = true
	c.mu.Unlock()
}

func (c *fencingUploadCache) restore() {
	c.mu.Lock()
	c.lost = false
	c.mu.Unlock()
}

// stealingReader revokes the cache lease once the request body has delivered
// stealAfter bytes, emulating a Redis lease that expires or is taken over in
// the middle of a chunk.
type stealingReader struct {
	r          io.Reader
	cache      *fencingUploadCache
	stealAfter int64
	read       int64
}

func (s *stealingReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.read += int64(n)
	if s.read >= s.stealAfter {
		s.cache.steal()
	}
	return n, err
}

type leaseFencingFixture struct {
	cache *fencingUploadCache
	post  http.Handler
	patch http.Handler
	token string
	scope string
}

func newLeaseFencingFixture(t *testing.T) *leaseFencingFixture {
	t.Helper()

	scope := t.TempDir()
	key := []byte("lease-fencing-fixture-key")
	perm := users.Permissions{Create: true, Modify: true}
	st := scopedUserStorage(t, scope, perm, key)

	base := newMemoryUploadCache()
	t.Cleanup(base.Close)
	cache := &fencingUploadCache{memoryUploadCache: base}

	return &leaseFencingFixture{
		cache: cache,
		post:  handle(tusPostHandler(cache), "", st, &settings.Server{}),
		patch: handle(tusPatchHandler(cache), "", st, &settings.Server{}),
		token: signToken(t, st, perm, key),
		scope: scope,
	}
}

func (f *leaseFencingFixture) create(t *testing.T, name string, length int) {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/"+name, http.NoBody)
	req.Header.Set("X-Auth", f.token)
	req.Header.Set("Upload-Length", strconv.Itoa(length))
	rec := httptest.NewRecorder()
	f.post.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status %d body %q", rec.Code, rec.Body.String())
	}
}

func (f *leaseFencingFixture) patchUpload(t *testing.T, name string, offset int, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPatch, "/"+name, body)
	req.ContentLength = -1
	req.Header.Set("X-Auth", f.token)
	req.Header.Set("Upload-Offset", strconv.Itoa(offset))
	req.Header.Set("Content-Type", "application/offset+octet-stream")
	rec := httptest.NewRecorder()
	f.patch.ServeHTTP(rec, req)
	return rec
}

// Losing the lease in the middle of a PATCH must stop the write and abort the
// request with a conflict. The unacknowledged prefix is rolled back under the
// still-held storage lock, so a retry at the same offset starts cleanly.
func TestTusPatchStopsWhenLeaseIsStolen(t *testing.T) {
	f := newLeaseFencingFixture(t)

	const length = 4 << 20
	f.create(t, "racing.bin", length)
	payload := testPayload(length)

	// Two 256 KiB buffers are read before the second write: the first write has
	// already hit the file when the lease disappears.
	body := &stealingReader{r: bytes.NewReader(payload), cache: f.cache, stealAfter: 2 * 256 << 10}
	rec := f.patchUpload(t, "racing.bin", 0, body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH after lease loss: status %d body %q, want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), errUploadLeaseLost.Error()) {
		t.Fatalf("PATCH response does not name the lost lease: %q", rec.Body.String())
	}

	info, err := os.Stat(filepath.Join(f.scope, "racing.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("lease loss left %d unacknowledged bytes on disk, want 0", info.Size())
	}

	// The abort must be final: no goroutine may keep writing after the handler
	// returned.
	info, err = os.Stat(filepath.Join(f.scope, "racing.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("file grew after the aborted PATCH: %d bytes", info.Size())
	}

	// With a healthy lease, the client can retry the same chunk from the same
	// offset and the upload completes with exactly the declared content.
	f.cache.restore()
	rec = f.patchUpload(t, "racing.bin", 0, bytes.NewReader(payload))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("retry PATCH: status %d body %q", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(f.scope, "racing.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("retried upload differs (got %d bytes, want %d)", len(got), len(payload))
	}
}

// A lease already lost before the first write must reject the PATCH without
// touching the file at all.
func TestTusPatchRejectsLeaseLostBeforeWrite(t *testing.T) {
	f := newLeaseFencingFixture(t)

	const length = 1 << 20
	f.create(t, "lost-early.bin", length)
	f.cache.steal()

	rec := f.patchUpload(t, "lost-early.bin", 0, bytes.NewReader(testPayload(length)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH with lost lease: status %d body %q, want 409", rec.Code, rec.Body.String())
	}
	info, err := os.Stat(filepath.Join(f.scope, "lost-early.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("wrote %d bytes despite a lost lease", info.Size())
	}
}
