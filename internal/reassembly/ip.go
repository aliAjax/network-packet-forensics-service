package reassembly

import (
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sync"
)

type Fragment struct {
	Offset  uint16
	More    bool
	Payload []byte
}
type FragmentSet struct {
	mu    sync.Mutex
	parts []Fragment
	total int
}

func (s *FragmentSet) Add(f Fragment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(f.Payload) > 4<<20 {
		return fmt.Errorf("fragment_too_large")
	}
	s.parts = append(s.parts, f)
	// f.Offset is in 8-byte units (RFC 791 fragment offset); the final fragment
	// (More=false) fixes the total datagram length in bytes.
	if !f.More {
		s.total = int(f.Offset)*8 + len(f.Payload)
	}
	return nil
}
func (s *FragmentSet) Complete() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.total > 0 }
func (s *FragmentSet) Assemble() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]byte, s.total)
	for _, p := range s.parts {
		n := int(p.Offset) * 8
		copy(out[n:n+len(p.Payload)], p.Payload)
	}
	return out
}

type FragmentTable struct {
	mu   sync.Mutex
	sets map[string]*FragmentSet
}

func NewFragmentTable() *FragmentTable { return &FragmentTable{sets: map[string]*FragmentSet{}} }
func (t *FragmentTable) Add(key string, f Fragment) error {
	t.mu.Lock()
	s := t.sets[key]
	if s == nil {
		s = &FragmentSet{}
		t.sets[key] = s
	}
	t.mu.Unlock()
	return s.Add(f)
}
func (t *FragmentTable) Clear(key string) { t.mu.Lock(); defer t.mu.Unlock(); delete(t.sets, key) }
func PacketKey(p domain.Packet) string    { return fmt.Sprintf("%d-%s", p.Number, p.Digest) }
