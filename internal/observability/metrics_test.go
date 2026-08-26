package observability

import "testing"

func TestMetricsSnapshotFlows(t *testing.T) {
	m := &Metrics{}
	m.Flows.Add(3)
	m.Packets.Add(5)
	if got := m.Snapshot()["flows"]; got != 3 {
		t.Fatalf("expected flows=3, got %d", got)
	}
}

func TestMetricsSnapshotErrors(t *testing.T) {
	m := &Metrics{}
	m.Errors.Add(2)
	m.Requests.Add(7)
	if got := m.Snapshot()["errors"]; got != 2 {
		t.Fatalf("expected errors=2, got %d", got)
	}
}
