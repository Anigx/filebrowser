//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fbhttp

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// fakeLeaseStore models the Redis side of the upload lease without a server.
type fakeLeaseStore struct {
	mu         sync.Mutex
	owner      string
	renewFails bool
	releases   int
}

func (f *fakeLeaseStore) acquire(_ context.Context, token string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.owner == "" {
		f.owner = token
		return true, nil
	}
	return f.owner == token, nil
}

func (f *fakeLeaseStore) owns(_ context.Context, token string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.owner == token, nil
}

func (f *fakeLeaseStore) renew(_ context.Context, token string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renewFails {
		return false, nil
	}
	return f.owner == token, nil
}

func (f *fakeLeaseStore) release(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releases++
	if f.owner == token {
		f.owner = ""
	}
	return nil
}

func (f *fakeLeaseStore) steal(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owner = token
}

// Ownership has to be re-checked by the fence: once another replica owns the
// lease, every later check in the same operation must fail.
func TestRedisUploadLeaseFenceDetectsOwnershipLoss(t *testing.T) {
	store := &fakeLeaseStore{}

	err := withRedisUploadLease(context.Background(), t.TempDir(), store, func(check uploadFence) error {
		if err := check(); err != nil {
			return fmt.Errorf("initial check: %w", err)
		}
		store.steal("another-replica")
		if err := check(); !errors.Is(err, errUploadLeaseLost) {
			return fmt.Errorf("check after takeover = %v, want errUploadLeaseLost", err)
		}
		// Loss is sticky: the cancelled lease context keeps reporting it.
		if err := check(); !errors.Is(err, errUploadLeaseLost) {
			return fmt.Errorf("second check after takeover = %v, want errUploadLeaseLost", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("withRedisUploadLease: %v", err)
	}
	if store.releases != 1 {
		t.Fatalf("lease released %d times, want 1", store.releases)
	}
}

// A failed renewal must cancel the fence even while the Redis key still names
// this operation as the owner.
func TestRedisUploadLeaseRenewalFailureCancelsFence(t *testing.T) {
	old := uploadLeaseRenewInterval
	uploadLeaseRenewInterval = 5 * time.Millisecond
	t.Cleanup(func() { uploadLeaseRenewInterval = old })

	store := &fakeLeaseStore{renewFails: true}
	err := withRedisUploadLease(context.Background(), t.TempDir(), store, func(check uploadFence) error {
		deadline := time.Now().Add(2 * time.Second)
		for {
			if err := check(); errors.Is(err, errUploadLeaseLost) {
				return nil
			}
			if time.Now().After(deadline) {
				return errors.New("fence did not report the failed renewal")
			}
			time.Sleep(time.Millisecond)
		}
	})
	if err != nil {
		t.Fatalf("withRedisUploadLease: %v", err)
	}
}

// The storage-root lock is what keeps a new lease owner from writing while the
// previous owner has lost Redis but not yet stopped.
func TestLockUploadRootExcludesSecondOwner(t *testing.T) {
	root := t.TempDir()

	unlock, err := lockUploadRoot(root)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if _, err := lockUploadRoot(root); !errors.Is(err, errUploadLeaseHeld) {
		t.Fatalf("second lock = %v, want errUploadLeaseHeld", err)
	}
	unlock()

	unlock, err = lockUploadRoot(root)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock()
}

// A second replica must not enter the handler while the first still holds the
// storage lock, and must be able to proceed once it is released.
func TestRedisUploadLeaseSerializesReplicas(t *testing.T) {
	store := &fakeLeaseStore{}
	root := t.TempDir()

	entered := make(chan struct{})
	release := make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- withRedisUploadLease(context.Background(), root, store, func(uploadFence) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	err := withRedisUploadLease(context.Background(), root, store, func(uploadFence) error {
		t.Error("second replica entered the handler while the first still held the lock")
		return nil
	})
	if !errors.Is(err, errUploadLeaseHeld) {
		t.Fatalf("second replica = %v, want errUploadLeaseHeld", err)
	}

	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first replica: %v", err)
	}

	if err := withRedisUploadLease(context.Background(), root, store, func(check uploadFence) error {
		return check()
	}); err != nil {
		t.Fatalf("lock not available after the first replica finished: %v", err)
	}
}
