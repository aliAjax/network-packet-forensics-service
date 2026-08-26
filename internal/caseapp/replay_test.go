package caseapp

import (
	"testing"

	"example.com/network-forensics/internal/domain"
	"example.com/network-forensics/internal/repository"
)

func TestReplayCountsCaptures(t *testing.T) {
	s := New(repository.New())
	c, err := s.CreateCase("demo")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	for i, pc := range []int{3, 5} {
		cap := domain.Capture{ID: domain.Packet{Payload: []byte{byte(i)}}.ComputeDigest(), PacketCount: pc}
		s.Repo.PutCapture(cap)
		c.CaptureIDs = append(c.CaptureIDs, cap.ID)
	}
	c.Version++
	_ = s.Repo.PutCase(c)
	res, err := s.Replay(c.ID)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if res.Packets != 8 {
		t.Fatalf("expected 8 packets replayed, got %d", res.Packets)
	}
}
