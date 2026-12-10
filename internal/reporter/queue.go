package reporter

import (
	"context"
	"database/sql"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Audit and metrics rows are written off the query path: Report and
// ReportMetrics only queue the row, and one writer per reporter inserts
// queued rows in batches. When the reporter database is slow or down the
// queue fills and further rows are dropped, counted and logged, rather than
// holding a goroutine and a connection per query.
const (
	// DefaultQueueSize is how many rows wait to be written before new
	// ones are dropped.
	DefaultQueueSize = 10000
	// DefaultBatchSize is the most rows one INSERT writes.
	DefaultBatchSize = 200
	// DefaultFlushInterval is how long a row may wait for a batch to fill.
	DefaultFlushInterval = 100 * time.Millisecond
	// DefaultMaxOpenConns caps the reporter's connection pool: the writer
	// uses one, dashboards and retention the rest.
	DefaultMaxOpenConns = 4

	// writeTimeout bounds one batch INSERT.
	writeTimeout = 10 * time.Second
	// closeTimeout bounds how long Close waits for queued rows.
	closeTimeout = 10 * time.Second
	// dropLogInterval rate-limits the warning about dropped rows.
	dropLogInterval = 10 * time.Second
)

// QueueOptions sizes a reporter's write queue. Zero values take the
// defaults above.
type QueueOptions struct {
	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration
}

// limitPool caps a reporter's connection pool. Without a cap every
// concurrent report could open a connection to the reporter database.
func limitPool(db *sql.DB, maxOpen int) {
	if db == nil {
		return
	}
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenConns
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(min(maxOpen, 2))
}

// writeQueue batches rows of type T to write.
type writeQueue[T any] struct {
	name  string
	write func(ctx context.Context, rows []T) error
	ch    chan T
	batch int
	every time.Duration

	mu     sync.RWMutex // held for writing by close, so no send races it
	closed bool
	done   chan struct{}

	dropped     atomic.Uint64 // rows not queued (queue full or closed)
	failed      atomic.Uint64 // rows whose INSERT failed
	lastDropLog atomic.Int64
}

func newWriteQueue[T any](name string, opts QueueOptions, write func(context.Context, []T) error) *writeQueue[T] {
	if opts.QueueSize <= 0 {
		opts.QueueSize = DefaultQueueSize
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = DefaultBatchSize
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = DefaultFlushInterval
	}
	q := &writeQueue[T]{
		name:  name,
		write: write,
		ch:    make(chan T, opts.QueueSize),
		batch: opts.BatchSize,
		every: opts.FlushInterval,
		done:  make(chan struct{}),
	}
	go q.run()
	return q
}

// add queues v without blocking. It reports false when v was dropped.
func (q *writeQueue[T]) add(v T) bool {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if !q.closed {
		select {
		case q.ch <- v:
			return true
		default:
		}
	}
	n := q.dropped.Add(1)
	now := time.Now().UnixNano()
	if last := q.lastDropLog.Load(); now-last >= int64(dropLogInterval) && q.lastDropLog.CompareAndSwap(last, now) {
		slog.Warn("reporter queue full or closed; rows dropped", "reporter", q.name, "dropped_total", n, "queue_size", cap(q.ch))
	}
	return false
}

// run writes queued rows in batches until the queue is closed and drained.
func (q *writeQueue[T]) run() {
	defer close(q.done)
	ticker := time.NewTicker(q.every)
	defer ticker.Stop()
	buf := make([]T, 0, q.batch)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		err := q.write(ctx, buf)
		cancel()
		if err != nil {
			total := q.failed.Add(uint64(len(buf)))
			slog.Error("reporter write failed; rows lost", "reporter", q.name, "rows", len(buf), "failed_total", total, "error", err)
		}
		clear(buf)
		buf = buf[:0]
	}
	for {
		select {
		case v, ok := <-q.ch:
			if !ok {
				flush()
				return
			}
			buf = append(buf, v)
			if len(buf) >= q.batch {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// close stops accepting rows and waits, up to closeTimeout, for the queued
// ones to be written.
func (q *writeQueue[T]) close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
	q.mu.Unlock()
	select {
	case <-q.done:
	case <-time.After(closeTimeout):
		slog.Warn("reporter queue not drained before close timeout", "reporter", q.name, "pending", len(q.ch))
	}
}

// Dropped returns how many rows were dropped because the queue was full or
// closed.
func (q *writeQueue[T]) Dropped() uint64 { return q.dropped.Load() }

// Failed returns how many queued rows could not be written.
func (q *writeQueue[T]) Failed() uint64 { return q.failed.Load() }
