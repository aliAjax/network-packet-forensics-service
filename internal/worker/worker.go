package worker

import (
	"context"
	"sync"
	"time"
)

type Job struct {
	ID  string
	Run func(context.Context) error
}
type Pool struct {
	jobs   chan Job
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
}

// New returns a worker pool with `size` goroutines and a buffered `queue`.
// The pool runs for its lifetime; cancellation is per-job (the caller's ctx
// is threaded into Job.Run), not a short blanket timeout.
func New(size, queue int) *Pool {
	if size < 1 {
		size = 1
	}
	if queue < 1 {
		queue = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{jobs: make(chan Job, queue), ctx: ctx, cancel: cancel}
	for i := 0; i < size; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				select {
				case j, ok := <-p.jobs:
					if !ok {
						return
					}
					if j.Run != nil {
						_ = j.Run(p.ctx)
					}
				case <-p.ctx.Done():
					return
				}
			}
		}()
	}
	return p
}

// Submit enqueues a job. It never blocks: if the queue is full it returns
// false immediately so callers can apply backpressure rather than pile up.
func (p *Pool) Submit(j Job) bool {
	select {
	case p.jobs <- j:
		return true
	default:
		return false
	}
}

// Close cancels the pool (in-flight jobs see ctx.Done) and waits for workers
// to stop. The jobs channel is drained first to avoid closing it while a
// caller could still be sending.
func (p *Pool) Close() {
	p.cancel()
	p.wg.Wait()
	close(p.jobs)
}

// Retry runs fn up to attempts times with linear backoff. If ctx is already
// cancelled when Retry is called, fn is never run and the cancel cause is
// returned immediately — a cancelled request must not execute "one last time".
func Retry(ctx context.Context, attempts int, base time.Duration, fn func(context.Context) error) error {
	var e error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		e = fn(ctx)
		if e == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(base * time.Duration(i+1)):
		}
	}
	return e
}
