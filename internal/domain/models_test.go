package domain

import "testing"

func TestMemoryIndexPutFlowNoPanic(t *testing.T) {
	idx := NewMemoryIndex()
	idx.PutFlow(Flow{ID: "f1", Key: FlowKey{Protocol: "TCP"}})
	if len(idx.ListFlows()) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(idx.ListFlows()))
	}
}

func TestSummarizeEvidenceNoPanic(t *testing.T) {
	items := []EvidenceItem{{ID: "e1", Kind: "packet"}, {ID: "e2", Kind: "flow"}}
	s := SummarizeEvidence(items)
	if s.Total != 2 || s.ByKind["packet"] != 1 || s.ByKind["flow"] != 1 {
		t.Fatalf("bad summary: total=%d byKind=%v", s.Total, s.ByKind)
	}
}
