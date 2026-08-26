package reassembly

import (
	"fmt"
	"time"
)

type Limits struct {
	MaxStreams  int
	MaxSegments int
	MaxBytes    int
	IdleTimeout time.Duration
}

func DefaultLimits() Limits {
	return Limits{MaxStreams: 10000, MaxSegments: 100000, MaxBytes: 64 << 20, IdleTimeout: 5 * time.Minute}
}
func (l Limits) Validate() error {
	if l.MaxStreams < 1 || l.MaxSegments < 1 || l.MaxBytes < 1 {
		return fmt.Errorf("reassembly_limits_invalid")
	}
	if l.IdleTimeout <= 0 {
		return fmt.Errorf("reassembly_timeout_invalid")
	}
	return nil
}

type StreamStats struct {
	Streams, Segments, Bytes int
	Evicted                  int
}

func (s *Stream) Stats() StreamStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, x := range s.Segments {
		n += len(x.Payload)
	}
	return StreamStats{Streams: 1, Segments: len(s.Segments), Bytes: n}
}
