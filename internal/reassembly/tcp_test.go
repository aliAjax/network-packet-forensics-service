package reassembly

import (
	"testing"
	"time"

	"example.com/network-forensics/internal/domain"
)

func assertReturns(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("function did not return within 2s")
	}
}

func TestStreamAddAfterOversize(t *testing.T) {
	s := NewStream(domain.FlowKey{})
	_ = s.Add(Segment{Payload: make([]byte, 4<<20+1)})
	assertReturns(t, func() {
		if err := s.Add(Segment{Payload: []byte("ok")}); err != nil {
			t.Fatalf("normal add should succeed, got %v", err)
		}
	})
}

func TestStreamAssembleMultiple(t *testing.T) {
	s := NewStream(domain.FlowKey{})
	_ = s.Add(Segment{Seq: 1, Payload: []byte("abcd")})
	_ = s.Add(Segment{Seq: 5, Payload: []byte("efgh")})
	out := s.Assemble()
	if len(out) != 8 {
		t.Fatalf("expected 8 assembled bytes, got %d", len(out))
	}
}

func TestStreamStatsReturns(t *testing.T) {
	s := NewStream(domain.FlowKey{})
	_ = s.Add(Segment{Seq: 1, Payload: []byte("abcd")})
	assertReturns(t, func() {
		st := s.Stats()
		if st.Bytes != 4 {
			t.Fatalf("expected 4 bytes, got %d", st.Bytes)
		}
	})
}
