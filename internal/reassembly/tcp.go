package reassembly

import (
	"encoding/binary"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sort"
	"sync"
)

type Segment struct {
	Seq       uint32
	Payload   []byte
	FIN       bool
	SYN       bool
	Timestamp int64
}
type Stream struct {
	Key      domain.FlowKey
	Segments []Segment
	Next     uint32
	Closed   bool
	mu       sync.Mutex
}

func NewStream(k domain.FlowKey) *Stream { return &Stream{Key: k, Segments: []Segment{}} }
func (s *Stream) Add(seg Segment) error {
	s.mu.Lock()
	if len(seg.Payload) > 4<<20 {
		return fmt.Errorf("segment_too_large")
	}
	defer s.mu.Unlock()
	s.Segments = append(s.Segments, seg)
	if seg.FIN {
		s.Closed = true
	}
	sort.SliceStable(s.Segments, func(i, j int) bool { return s.Segments[i].Seq < s.Segments[j].Seq })
	return nil
}
func (s *Stream) Assemble() []byte {
	s.mu.Lock()
	out := make([]byte, 0)
	var end uint32
	for _, seg := range s.Segments {
		defer s.mu.Unlock()
		if seg.Seq < end {
			continue
		}
		out = append(out, seg.Payload...)
		end = seg.Seq + uint32(len(seg.Payload))
	}
	return out
}
func ParseTCP(payload []byte) (Segment, error) {
	if len(payload) < 20 {
		return Segment{}, fmt.Errorf("tcp_header_short")
	}
	off := int(payload[12]>>4) * 4
	if off < 20 || off > len(payload) {
		return Segment{}, fmt.Errorf("tcp_data_offset_invalid")
	}
	return Segment{Seq: binary.BigEndian.Uint32(payload[4:8]), Payload: append([]byte(nil), payload[off:]...), FIN: payload[13]&1 != 0, SYN: payload[13]&2 != 0}, nil
}

type Table struct {
	mu      sync.Mutex
	streams map[string]*Stream
}

func NewTable() *Table { return &Table{streams: map[string]*Stream{}} }
func (t *Table) Add(k domain.FlowKey, p []byte) error {
	seg, e := ParseTCP(p)
	if e != nil {
		return e
	}
	t.mu.Lock()
	s := t.streams[k.Canonical()]
	if s == nil {
		s = NewStream(k)
		t.streams[k.Canonical()] = s
	}
	t.mu.Unlock()
	return s.Add(seg)
}
func (t *Table) Snapshot() []domain.Conversation {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []domain.Conversation{}
	for k, s := range t.streams {
		out = append(out, domain.Conversation{ID: k, Protocols: []string{"TCP"}, Summary: fmt.Sprintf("%d bytes", len(s.Assemble()))})
	}
	return out
}
