package protocol

import "testing"

func TestClassifyEmptyPayload(t *testing.T) {
	c := Classify([]byte{}, 0, 0)
	if c.Name != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN, got %s", c.Name)
	}
}

func TestClassifyDNSPort(t *testing.T) {
	c := Classify([]byte{}, 53, 0)
	if c.Name != "DNS" {
		t.Fatalf("expected DNS for port 53, got %s", c.Name)
	}
}
