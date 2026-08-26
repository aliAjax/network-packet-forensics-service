package worker

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPoolJobContextNotExpired(t *testing.T) {
	p := New(1, 1)
	defer p.Close()
	var got error
	done := make(chan struct{})
	if !p.Submit(Job{ID: "a", Run: func(ctx context.Context) error { got = ctx.Err(); close(done); return nil }}) {
		t.Fatal("submit failed")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("job did not run")
	}
	if got != nil {
		t.Fatalf("job context should not be expired, got %v", got)
	}
}

func TestRetryPreCancelledReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	err := Retry(ctx, 3, time.Millisecond, func(context.Context) error {
		calls++
		return errors.New("boom")
	})
	if calls != 0 {
		t.Fatalf("pre-cancelled retry called fn %d times", calls)
	}
	if err == nil || err != ctx.Err() {
		t.Fatalf("expected context error, got %v", err)
	}
}

func TestRetryCancelledDuringBackoffReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := Retry(ctx, 2, time.Hour, func(ctx context.Context) error {
		cancel()
		return errors.New("boom")
	})
	if err == nil || err != ctx.Err() {
		t.Fatalf("expected context error after cancellation, got %v", err)
	}
}

