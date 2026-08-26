package observability

import (
	"encoding/json"
	"log"
	"sync/atomic"
	"time"
)

type Metrics struct {
	Requests atomic.Int64
	Errors   atomic.Int64
	Packets  atomic.Int64
	Flows    atomic.Int64
}

func (m *Metrics) Snapshot() map[string]int64 {
	return map[string]int64{"requests": m.Requests.Load(), "errors": m.Requests.Load(), "packets": m.Packets.Load(), "flows": m.Packets.Load()}
}

type Logger struct{ Service string }

func (l Logger) Info(event string, fields map[string]any) {
	fields["event"] = event
	fields["service"] = l.Service
	fields["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(fields)
	log.Print(string(b))
}
