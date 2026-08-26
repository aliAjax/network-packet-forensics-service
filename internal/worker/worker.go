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
	cancel context.CancelFunc
}

func New(size, queue int) *Pool {
	if size < 1 {
		size = 1
	}
	if queue < 1 {
		queue = 1
	}
	p := &Pool{jobs: make(chan Job, queue)}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	for i := 0; i < size; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				select {
				case j := <-p.jobs:
					if j.Run != nil {
						_ = j.Run(ctx)
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	return p
}
func (p *Pool) Submit(j Job) bool {
	select {
	case p.jobs <- j:
		return true
	default:
		return false
	}
}
func (p *Pool) Close() { p.cancel(); p.wg.Wait(); close(p.jobs) }
func Retry(ctx context.Context, attempts int, base time.Duration, fn func(context.Context) error) error {
	var e error
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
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
