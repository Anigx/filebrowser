package fbhttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const uploadLeaseTTL = 30 * time.Second

// uploadLeaseRenewInterval is a variable so lease-loss tests can shorten it.
var uploadLeaseRenewInterval = uploadLeaseTTL / 3

var (
	redisReleaseLease = redis.NewScript(`if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`)
	redisRenewLease   = redis.NewScript(`if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("pexpire", KEYS[1], ARGV[2]) else return 0 end`)
)

type redisUploadCache struct{ client *redis.Client }

type redisUploadEntry struct {
	Size     int64  `json:"size"`
	ObjectID string `json:"objectID"`
}

func newRedisUploadCache(redisURL string) (*redisUploadCache, error) {
	if redisURL == "" {
		return nil, fmt.Errorf("redis URL is required")
	}
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid redis URL: %w", err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(context.Background()).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to redis: %w", err)
	}
	return &redisUploadCache{client: client}, nil
}
func (c *redisUploadCache) filePathKey(filePath string) string {
	return "filebrowser:upload:" + filePath
}
func (c *redisUploadCache) leaseKey() string { return "filebrowser:upload:lease" }
func (c *redisUploadCache) Register(filePath string, fileSize int64, objectID string, _ func() error) {
	value, err := json.Marshal(redisUploadEntry{Size: fileSize, ObjectID: objectID})
	if err == nil {
		err = c.client.Set(context.Background(), c.filePathKey(filePath), value, uploadCacheTTL).Err()
	}
	if err != nil {
		log.Printf("failed to register upload in redis cache: %v", err)
	}
}
func (c *redisUploadCache) Complete(filePath string) {
	if err := c.client.Del(context.Background(), c.filePathKey(filePath)).Err(); err != nil {
		log.Printf("failed to complete upload in redis cache: %v", err)
	}
}
func (c *redisUploadCache) Get(filePath string) (uploadCacheEntry, error) {
	result, err := c.client.Get(context.Background(), c.filePathKey(filePath)).Result()
	if errors.Is(err, redis.Nil) {
		return uploadCacheEntry{}, fmt.Errorf("no active upload found for the given path")
	}
	if err != nil {
		return uploadCacheEntry{}, fmt.Errorf("redis error: %w", err)
	}
	var entry redisUploadEntry
	if err := json.Unmarshal([]byte(result), &entry); err != nil || entry.ObjectID == "" {
		if err == nil {
			err = fmt.Errorf("missing object binding")
		}
		return uploadCacheEntry{}, fmt.Errorf("invalid upload cache entry: %w", err)
	}
	c.Touch(filePath)
	return uploadCacheEntry{size: entry.Size, objectID: entry.ObjectID}, nil
}
func (c *redisUploadCache) Touch(filePath string) {
	if err := c.client.Expire(context.Background(), c.filePathKey(filePath), uploadCacheTTL).Err(); err != nil {
		log.Printf("failed to touch upload in redis cache: %v", err)
	}
}
func (c *redisUploadCache) InvalidatePathPrefix(path string) {
	prefix := strings.TrimRight(path, "/")
	keyPrefix := c.filePathKey(prefix)
	var cursor uint64
	for {
		keys, next, err := c.client.Scan(context.Background(), cursor, keyPrefix+"*", 100).Result()
		if err != nil {
			log.Printf("failed to scan upload cache for invalidation: %v", err)
			return
		}
		for _, key := range keys {
			filePath := strings.TrimPrefix(key, "filebrowser:upload:")
			if filePath == prefix || strings.HasPrefix(filePath, prefix+"/") {
				if err := c.client.Del(context.Background(), key).Err(); err != nil {
					log.Printf("failed to invalidate upload cache entry: %v", err)
				}
			}
		}
		if next == 0 {
			return
		}
		cursor = next
	}
}
func randomLeaseToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type uploadLeaseStore interface {
	acquire(ctx context.Context, token string) (bool, error)
	owns(ctx context.Context, token string) (bool, error)
	renew(ctx context.Context, token string) (bool, error)
	release(ctx context.Context, token string) error
}

func (c *redisUploadCache) acquire(ctx context.Context, token string) (bool, error) {
	return c.client.SetNX(ctx, c.leaseKey(), token, uploadLeaseTTL).Result()
}

func (c *redisUploadCache) owns(ctx context.Context, token string) (bool, error) {
	owner, err := c.client.Get(ctx, c.leaseKey()).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	return owner == token, err
}

func (c *redisUploadCache) renew(ctx context.Context, token string) (bool, error) {
	n, err := redisRenewLease.Run(ctx, c.client, []string{c.leaseKey()}, token, uploadLeaseTTL.Milliseconds()).Int()
	return n == 1, err
}

func (c *redisUploadCache) release(ctx context.Context, token string) error {
	return redisReleaseLease.Run(ctx, c.client, []string{c.leaseKey()}, token).Err()
}

func (c *redisUploadCache) WithLease(ctx context.Context, root string, fn func(uploadFence) error) error {
	return withRedisUploadLease(ctx, root, c, fn)
}

func withRedisUploadLease(ctx context.Context, root string, leases uploadLeaseStore, fn func(uploadFence) error) error {
	unlock, err := lockUploadRoot(root)
	if err != nil {
		return err
	}
	defer unlock()

	token, err := randomLeaseToken()
	if err != nil {
		return err
	}
	ok, err := leases.acquire(ctx, token)
	if err != nil {
		return fmt.Errorf("acquire upload lease: %w", err)
	}
	if !ok {
		return errUploadLeaseHeld
	}
	defer func() {
		if err := leases.release(context.Background(), token); err != nil {
			log.Printf("failed to release upload lease: %v", err)
		}
	}()

	leaseCtx, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	defer func() {
		cancel(nil)
		<-done
	}()
	go func() {
		defer close(done)
		ticker := time.NewTicker(uploadLeaseRenewInterval)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				if ok, err := leases.renew(leaseCtx, token); err != nil || !ok {
					cancel(uploadLeaseFailure(err))
					return
				}
			}
		}
	}()
	return fn(func() error {
		if err := context.Cause(leaseCtx); err != nil {
			return uploadLeaseFailure(err)
		}
		ok, err := leases.owns(leaseCtx, token)
		if err != nil || !ok {
			cancel(uploadLeaseFailure(err))
		}
		if err := context.Cause(leaseCtx); err != nil {
			return uploadLeaseFailure(err)
		}
		return nil
	})
}

func uploadLeaseFailure(err error) error {
	if err == nil {
		return errUploadLeaseLost
	}
	if errors.Is(err, errUploadLeaseLost) {
		return err
	}
	return fmt.Errorf("%w: %w", errUploadLeaseLost, err)
}
func (c *redisUploadCache) Close() { _ = c.client.Close() }
