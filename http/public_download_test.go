package fbhttp

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
	"golang.org/x/crypto/bcrypt"
)

const (
	shareTestPassword = "a +/% password"
	shareTestDownload = "/base/api/public/dl/"
)

func publicDownloadTestStorage(t *testing.T) (*storage.Storage, *settings.Server) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(root, "docs", name), []byte("content "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := scopedUserStorage(t, root, users.Permissions{Share: true, Download: true}, []byte("test-signing-key"))
	hash, err := bcrypt.GenerateFromPassword([]byte(shareTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []*share.Link{
		{Hash: "first", UserID: 1, Path: "/docs", PasswordHash: string(hash), Token: "legacy-token"},
		{Hash: "second", UserID: 1, Path: "/docs", PasswordHash: string(hash)},
		{Hash: "single", UserID: 1, Path: "/docs/a.txt", PasswordHash: string(hash)},
		{Hash: "open", UserID: 1, Path: "/docs"},
	} {
		if err := st.Share.Save(link); err != nil {
			t.Fatal(err)
		}
	}
	return st, &settings.Server{Root: root, BaseURL: "/base"}
}

func issueShareDownload(t *testing.T, handler http.Handler, target string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.Header.Set("X-SHARE-PASSWORD", url.QueryEscape(shareTestPassword))
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	var body struct{ Ticket string }
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Ticket == "" {
		t.Fatalf("issue download: %d %q", res.Code, res.Body.String())
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("download ticket response must not be cached")
	}
	return body.Ticket
}

func getShareDownload(handler http.Handler, target, ticket string, headers ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if ticket != "" {
		query := req.URL.Query()
		query.Set("ticket", ticket)
		req.URL.RawQuery = query.Encode()
	}
	for _, setHeader := range headers {
		setHeader(req)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	return res
}

func TestPublicSharePasswordDownloadAndPreview(t *testing.T) {
	st, srv := publicDownloadTestStorage(t)
	handler, err := NewHandler(nil, nil, nil, st, srv, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"first/", "first/a.txt", "single"} {
		res := getShareDownload(handler, "/base/api/public/share/"+path, "", func(req *http.Request) {
			req.Header.Set("X-SHARE-PASSWORD", url.QueryEscape(shareTestPassword))
		})
		if res.Code != 200 || !strings.Contains(res.Body.String(), `"hasPassword":true`) ||
			strings.Contains(res.Body.String(), `"token"`) || strings.Contains(res.Body.String(), `"ticket"`) {
			t.Fatalf("login/listing for %s: %d %q", path, res.Code, res.Body.String())
		}
		if path == "first/" && !strings.Contains(res.Body.String(), `"name":"a.txt"`) {
			t.Fatalf("directory contents missing: %s", res.Body)
		}
	}

	target := shareTestDownload + "single/docs/a.txt"
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.Header.Set("X-SHARE-PASSWORD", "wrong")
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != 401 {
		t.Fatalf("incorrect password: got %d", res.Code)
	}
	download := getShareDownload(handler, target, issueShareDownload(t, handler, target))
	if download.Code != 200 || download.Body.String() != "content a.txt" ||
		!strings.HasPrefix(download.Header().Get("Content-Disposition"), "attachment;") ||
		download.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("protected download: %d %q %v", download.Code, download.Body, download.Header())
	}

	target = shareTestDownload + "first/a.txt?inline=true"
	ticket := issueShareDownload(t, handler, target)
	preview := getShareDownload(handler, target, ticket)
	if preview.Code != 200 || preview.Body.String() != "content a.txt" ||
		!strings.HasPrefix(preview.Header().Get("Content-Disposition"), "inline;") {
		t.Fatalf("protected preview: %d %q %v", preview.Code, preview.Body, preview.Header())
	}
	cookies := preview.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode ||
		cookies[0].Path != "/base/api/public/dl/first/a.txt" {
		t.Fatalf("unexpected range retry cookie: %v", cookies)
	}
	rangeHeader := func(req *http.Request) { req.Header.Set("Range", "bytes=0-6") }
	if res := getShareDownload(handler, target, ticket, rangeHeader); res.Code != 401 {
		t.Fatalf("range replay without browser cookie: %d", res.Code)
	}
	addCookie := func(req *http.Request) { req.AddCookie(cookies[0]) }
	if res := getShareDownload(handler, target, ticket, addCookie); res.Code != 401 {
		t.Fatalf("non-range replay with browser cookie: %d", res.Code)
	}
	if res := getShareDownload(handler, target, ticket, rangeHeader, addCookie); res.Code != 206 || res.Body.String() != "content" {
		t.Fatalf("browser range retry: %d %q", res.Code, res.Body)
	}
	if res := getShareDownload(handler, shareTestDownload+"first/b.txt?inline=true", ticket, rangeHeader, addCookie); res.Code != 401 {
		t.Fatalf("range proof reused for another path: %d", res.Code)
	}

	target = shareTestDownload + "first/?files=%2Fa.txt%2C%2Fb.txt&algo=zip"
	archive := getShareDownload(handler, target, issueShareDownload(t, handler, target))
	z, err := zip.NewReader(bytes.NewReader(archive.Body.Bytes()), int64(archive.Body.Len()))
	if archive.Code != 200 || err != nil || len(z.File) != 2 {
		t.Fatalf("protected selected files archive: %d %v", archive.Code, err)
	}

	open := getShareDownload(handler, shareTestDownload+"open/a.txt", "")
	if open.Code != 200 || open.Body.String() != "content a.txt" {
		t.Fatalf("unprotected download: %d %q", open.Code, open.Body)
	}
}

func TestPublicShareDownloadTicketOneUseAndExpiry(t *testing.T) {
	st, srv := publicDownloadTestStorage(t)
	downloads := newShareDownloads()
	now := time.Now()
	downloads.now = func() time.Time { return now }
	wrap := func(fn handleFunc) http.Handler {
		return handle(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
			d.shareDownloads = downloads
			return fn(w, r, d)
		}, shareTestDownload, st, srv)
	}
	post, get := wrap(downloads.issueHandler), wrap(publicDlHandler)
	target := shareTestDownload + "first/a.txt"
	ticket := issueShareDownload(t, post, target)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- getShareDownload(get, target, ticket).Code }()
	}
	first, second := <-results, <-results
	if min(first, second) != http.StatusOK || max(first, second) != http.StatusUnauthorized {
		t.Fatalf("concurrent redemption must succeed exactly once: %d, %d", first, second)
	}

	ticket = issueShareDownload(t, post, target)
	now = now.Add(time.Minute)
	if res := getShareDownload(get, target, ticket); res.Code != 401 || strings.Contains(res.Body.String(), "content") {
		t.Fatalf("expired unused ticket: %d %q", res.Code, res.Body)
	}
}

func TestPublicShareDownloadTicketBinding(t *testing.T) {
	st, srv := publicDownloadTestStorage(t)
	handler, err := NewHandler(nil, nil, nil, st, srv, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	target := shareTestDownload + "first/?files=%2Fa.txt"
	for name, path := range map[string]string{
		"hash":      "second/?files=%2Fa.txt",
		"path":      "first/b.txt?files=%2Fa.txt",
		"selection": "first/?files=%2Fb.txt",
		"mode":      "first/?files=%2Fa.txt&inline=true",
	} {
		t.Run(name, func(t *testing.T) {
			ticket := issueShareDownload(t, handler, target)
			res := getShareDownload(handler, shareTestDownload+path, ticket)
			if res.Code != 401 || strings.Contains(res.Body.String(), "content") {
				t.Fatalf("accepted modified target: %d %q", res.Code, res.Body)
			}
			if res := getShareDownload(handler, target, ticket); res.Code != 200 {
				t.Fatalf("modified request consumed valid ticket: %d", res.Code)
			}
		})
	}
	ticket := issueShareDownload(t, handler, target)
	if res := getShareDownload(handler, target, strings.Repeat("X", len(ticket))); res.Code != 401 {
		t.Fatalf("accepted a forged ticket: %d", res.Code)
	}
	res := getShareDownload(handler, "/base/api/public/share/first/", ticket)
	if res.Code != 401 {
		t.Fatalf("download ticket authorized a directory listing: %d", res.Code)
	}
	if res := getShareDownload(handler, target, ticket); res.Code != 200 {
		t.Fatalf("listing or forged ticket request consumed valid ticket: %d", res.Code)
	}
}
