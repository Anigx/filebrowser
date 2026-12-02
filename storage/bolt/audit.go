package bolt

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/asdine/storm/v3"
	bolt "go.etcd.io/bbolt"

	"github.com/filebrowser/filebrowser/v2/audit"
)

// auditBucket stores audit entries keyed by a monotonically increasing
// sequence. Iterating the bucket backwards therefore yields newest-first
// pages without a separate timestamp index.
var auditBucket = []byte("audit_log")
var auditMetaBucket = []byte("audit_meta")
var auditCountKey = []byte("count")

// auditSeenPrefix is followed by the big-endian user ID. The last sequence a
// user has seen is kept in the meta bucket so unread counts are a constant-time
// subtraction instead of a scan over the capped log.
var auditSeenPrefix = []byte("seen:")

type auditBackend struct {
	db         *storm.DB
	maxEntries int
}

func (s auditBackend) Add(entry *audit.Entry) error {
	if entry == nil {
		return errors.New("nil audit entry")
	}
	if entry.Time.IsZero() {
		entry.Time = time.Now().UTC()
	} else {
		entry.Time = entry.Time.UTC()
	}

	maxEntries := s.maxEntries
	if maxEntries <= 0 {
		maxEntries = audit.DefaultMaxEntries
	}

	return s.db.Bolt.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(auditBucket)
		if err != nil {
			return err
		}
		meta, err := tx.CreateBucketIfNotExists(auditMetaBucket)
		if err != nil {
			return err
		}

		count := 0
		if raw := meta.Get(auditCountKey); raw != nil {
			count = int(binary.BigEndian.Uint64(raw))
		} else {
			// First write after upgrading from a database without the counter.
			count = bucket.Stats().KeyN
		}

		id, err := bucket.NextSequence()
		if err != nil {
			return err
		}
		entry.ID = id

		encoded, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if err := bucket.Put(uint64Bytes(id), encoded); err != nil {
			return err
		}
		count++

		// Drop the oldest entries first so the bound holds inside the same
		// transaction as the insert; concurrent writers cannot overshoot it.
		for count > maxEntries {
			oldest, _ := bucket.Cursor().First()
			if oldest == nil {
				break
			}
			if err := bucket.Delete(oldest); err != nil {
				return err
			}
			count--
		}

		return meta.Put(auditCountKey, uint64Bytes(uint64(count)))
	})
}

func (s auditBackend) List(filter audit.Filter) (*audit.Page, error) {
	page := filter.Page
	if page < 1 {
		page = 1
	}
	perPage := filter.PerPage
	if perPage < 1 {
		perPage = 50
	}
	filter.Page, filter.PerPage = page, perPage

	result := &audit.Page{
		Page:    page,
		PerPage: perPage,
		Entries: make([]*audit.Entry, 0, perPage),
	}
	offset := (page - 1) * perPage

	index := 0
	err := s.ForEach(filter, func(entry *audit.Entry) error {
		result.Total++
		if index >= offset && len(result.Entries) < perPage {
			copied := *entry
			result.Entries = append(result.Entries, &copied)
		}
		index++
		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

func (s auditBackend) ForEach(filter audit.Filter, fn func(*audit.Entry) error) error {
	return s.db.Bolt.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(auditBucket)
		if bucket == nil {
			return nil
		}

		cursor := bucket.Cursor()
		for key, value := cursor.Last(); key != nil; key, value = cursor.Prev() {
			var entry audit.Entry
			if err := json.Unmarshal(value, &entry); err != nil {
				return err
			}
			if !filter.Matches(&entry) {
				continue
			}
			if err := fn(&entry); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s auditBackend) Unread(userID uint) (int, error) {
	if userID == 0 {
		return 0, nil
	}

	unread := 0
	err := s.db.Bolt.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(auditBucket)
		if bucket == nil {
			return nil
		}

		latest := auditLatestSequence(bucket)
		if latest == 0 {
			return nil
		}

		meta := tx.Bucket(auditMetaBucket)
		var seen uint64
		if meta != nil {
			if raw := meta.Get(auditSeenKey(userID)); len(raw) == 8 {
				seen = binary.BigEndian.Uint64(raw)
			}
		}
		if seen >= latest {
			return nil
		}

		unread = int(latest - seen)
		// Pruning removes the oldest entries, so a user who has not opened the
		// log for a long time must not be shown more unread entries than are
		// actually still stored.
		if meta != nil {
			if raw := meta.Get(auditCountKey); len(raw) == 8 {
				if stored := int(binary.BigEndian.Uint64(raw)); unread > stored {
					unread = stored
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return unread, nil
}

func (s auditBackend) MarkSeen(userID uint) error {
	if userID == 0 {
		return nil
	}

	return s.db.Bolt.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists(auditMetaBucket)
		if err != nil {
			return err
		}
		latest := auditLatestSequence(tx.Bucket(auditBucket))
		return meta.Put(auditSeenKey(userID), uint64Bytes(latest))
	})
}

// auditLatestSequence returns the newest entry sequence without walking the
// log. Bucket.Sequence is maintained by NextSequence in Add.
func auditLatestSequence(bucket *bolt.Bucket) uint64 {
	if bucket == nil {
		return 0
	}
	if sequence := bucket.Sequence(); sequence > 0 {
		return sequence
	}
	// Fall back to the newest key for databases written before the sequence
	// was used (the sequence is still persisted once Add runs).
	if key, _ := bucket.Cursor().Last(); len(key) == 8 {
		return binary.BigEndian.Uint64(key)
	}
	return 0
}

func auditSeenKey(userID uint) []byte {
	key := make([]byte, len(auditSeenPrefix)+8)
	copy(key, auditSeenPrefix)
	binary.BigEndian.PutUint64(key[len(auditSeenPrefix):], uint64(userID))
	return key
}

func uint64Bytes(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return buf[:]
}
