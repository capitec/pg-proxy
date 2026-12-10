package proxy

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Audit and metrics writes (REPORTER_TYPE=postgres) are made off the query
// path: a slow reporter database must not stall queries, nor a burst of
// queries open a connection per write.
const (
	auditQueueSize    = 10000
	auditWorkers      = 4
	auditWriteTimeout = 5 * time.Second
)

// auditQueue runs report writes on a few workers. When the queue is full
// a write is dropped and counted, never waited for.
type auditQueue struct {
	once    sync.Once
	mu      sync.RWMutex // guards closed against sends on a closed jobs
	closed  bool
	jobs    chan func(context.Context)
	wg      sync.WaitGroup
	dropped atomic.Int64
	lastLog atomic.Int64 // unix seconds of the last drop warning
}

func (q *auditQueue) start() {
	q.jobs = make(chan func(context.Context), auditQueueSize)
	for range auditWorkers {
		q.wg.Add(1)
		go func() {
			defer q.wg.Done()
			for job := range q.jobs {
				q.run(job)
			}
		}()
	}
}

func (q *auditQueue) run(job func(context.Context)) {
	defer recoverSession("audit write", nil)
	ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
	defer cancel()
	job(ctx)
}

// submit queues job, or drops it when the queue is full or closed.
func (q *auditQueue) submit(job func(context.Context)) {
	q.once.Do(q.start)
	q.mu.RLock()
	defer q.mu.RUnlock()
	if !q.closed {
		select {
		case q.jobs <- job:
			return
		default:
		}
	}
	n := q.dropped.Add(1)
	now := time.Now().Unix()
	if last := q.lastLog.Load(); now-last >= 10 && q.lastLog.CompareAndSwap(last, now) {
		slog.Warn("audit queue full: report dropped (the reporter database is slow or down)", "dropped_total", n)
	}
}

// close stops accepting writes and waits up to timeout for the queued ones.
func (q *auditQueue) close(timeout time.Duration) {
	q.once.Do(q.start)
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.jobs)
	}
	q.mu.Unlock()
	done := make(chan struct{})
	go func() { q.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		slog.Warn("audit queue not drained before shutdown", "pending", len(q.jobs))
	}
}
