package caseapp

import (
	"encoding/json"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"time"
)

type Report struct {
	Case        domain.Case            `json:"case"`
	Evidence    domain.EvidenceSummary `json:"evidence"`
	Flows       []domain.Flow          `json:"flows"`
	GeneratedAt time.Time              `json:"generated_at"`
}

func (s *Service) BuildReport(caseID string) (Report, error) {
	c, ok := s.Repo.GetCase(caseID)
	if !ok {
		return Report{}, fmt.Errorf("case_not_found")
	}
	items := s.Chain.List(caseID)
	return Report{Case: c, Evidence: domain.SummarizeEvidence(items), Flows: s.Repo.ListFlows(), GeneratedAt: time.Now().UTC()}, nil
}
func (s *Service) ReportJSON(caseID string) ([]byte, error) {
	r, e := s.BuildReport(caseID)
	if e != nil {
		return nil, e
	}
	return json.MarshalIndent(r, "", "  ")
}
func (s *Service) ReportDigest(caseID string) (string, error) {
	b, e := s.ReportJSON(caseID)
	if e != nil {
		return "", e
	}
	return domain.Packet{Payload: b}.ComputeDigest(), nil
}
