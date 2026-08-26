package repository

import (
	"testing"

	"example.com/network-forensics/internal/domain"
)

func TestMemoryNewNoPanic(t *testing.T) {
	r := New()
	r.PutCapture(domain.Capture{ID: "c1"})
	if _, ok := r.GetCapture("c1"); !ok {
		t.Fatal("capture not stored")
	}
}

func TestCaptureStatsReturnsMap(t *testing.T) {
	r := New()
	got := r.CaptureStats("missing")
	if got == nil {
		t.Fatal("CaptureStats returned nil map for unknown id")
	}
}
