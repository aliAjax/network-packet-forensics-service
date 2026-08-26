package observability

import (
	"sync/atomic"
	"time"
)

type Health struct {
	ready   atomic.Bool
	started time.Time
}

func NewHealth() *Health          { h := &Health{started: time.Now()}; h.ready.Store(true); return h }
func (h *Health) SetReady(v bool) { h.ready.Store(v) }
func (h *Health) Snapshot() map[string]any {
	return map[string]any{"ready": h.ready.Load(), "uptime_seconds": int(time.Since(h.started).Seconds())}
}
