package caseapp

import (
	"testing"
	"time"

	"example.com/network-forensics/internal/domain"
	"example.com/network-forensics/internal/repository"
)

func TestQueryFlowFilterUntil(t *testing.T) {
	s := New(repository.New())
	s.Repo.PutFlow(domain.Flow{
		ID: "f1", CaptureID: "c1",
		Key: domain.FlowKey{Src: domain.Endpoint{IP: "10.0.0.1"}, Dst: domain.Endpoint{IP: "10.0.0.2"}, Protocol: "TCP"},
		FirstSeen: time.Unix(10, 0), LastSeen: time.Unix(40, 0),
	})
	until := time.Unix(25, 0)
	got := s.QueryFlowFilter(FlowFilter{Until: until})
	if len(got) != 1 {
		t.Fatalf("expected 1 flow with FirstSeen <= until, got %d", len(got))
	}
}

func TestValidateFilterLimitUpperBound(t *testing.T) {
	if err := ValidateFilter(FlowFilter{Limit: 2000}); err == nil {
		t.Fatal("limit above 1000 should be rejected")
	}
}
