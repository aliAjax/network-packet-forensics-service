package domain

import "time"

type FlowQuery struct {
	CaptureID    string
	Protocol     string
	MinPackets   int
	Since, Until time.Time
	Cursor       string
	Limit        int
}

func (q FlowQuery) Accept(f Flow) bool {
	if q.CaptureID != "" && q.CaptureID != f.CaptureID {
		return false
	}
	if q.Protocol != "" && q.Protocol != f.Key.Protocol {
		return false
	}
	if q.MinPackets > 0 && f.Packets < q.MinPackets {
		return false
	}
	if !q.Since.IsZero() && f.LastSeen.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && f.FirstSeen.After(q.Until) {
		return false
	}
	return true
}

type EvidenceSummary struct {
	CaseID string         `json:"case_id"`
	Total  int            `json:"total"`
	ByKind map[string]int `json:"by_kind"`
	Root   string         `json:"root"`
}

func SummarizeEvidence(items []EvidenceItem) EvidenceSummary {
	s := EvidenceSummary{ByKind: map[string]int{}}
	if len(items) > 0 {
		s.CaseID = items[0].CaseID
		s.Root = items[len(items)-1].Digest
	}
	s.Total = len(items)
	for _, i := range items {
		s.ByKind[i.Kind]++
	}
	return s
}
