package audit

import (
	"log"
	"sync"
)

// recorderQueueSize is large enough to absorb bursts (for example a TUS upload
// finishing while several downloads are in flight) without making a file
// operation wait for the Bolt write.
const recorderQueueSize = 1024

// Recorder writes entries asynchronously. Record never blocks the request
// that produced the entry: when the queue is full the entry is dropped and a
// warning is written to the server log instead.
type Recorder struct {
	store Store
	queue chan *Entry
	done  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup
}

// NewRecorder starts the background writer for store.
func NewRecorder(store Store) *Recorder {
	r := &Recorder{
		store: store,
		queue: make(chan *Entry, recorderQueueSize),
		done:  make(chan struct{}),
	}
	r.wg.Add(1)
	go r.run()
	return r
}

// Record queues an entry for persistence. It never blocks and never returns
// an error: logging must not fail the file operation.
func (r *Recorder) Record(entry *Entry) {
	if r == nil || entry == nil {
		return
	}
	select {
	case r.queue <- entry:
	default:
		log.Printf("WARN: audit queue full, dropping %s entry for %s", entry.Action, entry.Path)
	}
}

// Close drains queued entries and stops the background writer.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.once.Do(func() { close(r.done) })
	r.wg.Wait()
}

func (r *Recorder) run() {
	defer r.wg.Done()
	for {
		select {
		case entry := <-r.queue:
			r.write(entry)
		case <-r.done:
			for {
				select {
				case entry := <-r.queue:
					r.write(entry)
				default:
					return
				}
			}
		}
	}
}

func (r *Recorder) write(entry *Entry) {
	if err := r.store.Add(entry); err != nil {
		log.Printf("WARN: failed to write audit entry: %v", err)
	}
}
