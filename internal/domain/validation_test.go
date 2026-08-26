package domain

import (
	"testing"
	"time"
)

func TestValidateFlowZeroLastSeen(t *testing.T) {
	f := Flow{
		ID: "f1",
		Key: FlowKey{
			Src:      Endpoint{IP: "10.0.0.1"},
			Dst:      Endpoint{IP: "10.0.0.2"},
			Protocol: "TCP",
		},
		FirstSeen: time.Unix(10, 0),
		LastSeen:  time.Time{},
	}
	if err := ValidateFlow(f); err != nil {
		t.Fatalf("zero LastSeen should be allowed, got %v", err)
	}
}

func TestValidateFlowInvalidIP(t *testing.T) {
	f := Flow{ID: "f2", Key: FlowKey{Src: Endpoint{IP: "not-an-ip"}, Dst: Endpoint{IP: "10.0.0.2"}, Protocol: "TCP"}}
	if err := ValidateFlow(f); err == nil {
		t.Fatal("invalid source IP should be rejected")
	}
}

func TestIsExpiredZeroTime(t *testing.T) {
	if IsExpired(time.Time{}, time.Minute, time.Now()) {
		t.Fatal("zero time should not be expired")
	}
}
