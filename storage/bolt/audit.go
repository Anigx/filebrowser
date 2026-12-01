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

	err := s.db.Bolt.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(auditBucket)
		if bucket == nil {
			return nil
		}

		cursor := bucket.Cursor()
		index := 0
		for key, value := cursor.Last(); key != nil; key, value = cursor.Prev() {
			var entry audit.Entry
			if err := json.Unmarshal(value, &entry); err != nil {
				return err
			}
			if !filter.Matches(&entry) {
				continue
			}

			result.Total++
			if index >= offset && len(result.Entries) < perPage {
				result.Entries = append(result.Entries, &entry)
			}
			index++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

func uint64Bytes(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return buf[:]
}
