package caseapp

import (
	"bytes"
	"example.com/network-forensics/internal/domain"
	"example.com/network-forensics/internal/evidence"
	"example.com/network-forensics/internal/filter"
	"example.com/network-forensics/internal/pcap"
	"example.com/network-forensics/internal/repository"
	"example.com/network-forensics/pkg/ids"
	"fmt"
	"io"
	"strings"
	"time"
)

type Service struct {
	Repo       *repository.Memory
	Chain      *evidence.Chain
	MaxPackets int
	MaxPayload int
}

func New(r *repository.Memory) *Service {
	return &Service{Repo: r, Chain: evidence.New(), MaxPackets: 100000, MaxPayload: 4 << 20}
}
func (s *Service) CreateCase(name string) (domain.Case, error) {
	c := domain.Case{ID: ids.New("case"), Name: strings.TrimSpace(name), Status: "opened", CreatedAt: time.Now()}
	if c.Name == "" {
		return c, fmt.Errorf("case_name_required")
	}
	return c, s.Repo.PutCase(c)
}
func (s *Service) IngestPCAP(caseID string, data []byte) (domain.Capture, []domain.Flow, error) {
	c, ok := s.Repo.GetCase(caseID)
	if !ok {
		return domain.Capture{}, nil, fmt.Errorf("case_not_found")
	}
	if c.Status == "sealed" {
		return domain.Capture{}, nil, fmt.Errorf("case_sealed")
	}
	packets, meta, e := pcap.ReadAll(bytes.NewReader(data), s.MaxPackets)
	if e != nil && e != io.EOF {
		return meta, nil, e
	}
	meta.ID = ids.New("cap")
	meta.Name = "uploaded"
	meta.Source = "api"
	meta.CreatedAt = time.Now()
	meta.Status = "parsed"
	meta.Digest = domain.Packet{Payload: data}.ComputeDigest()
	s.Repo.PutCapture(meta)
	c.CaptureIDs = append(c.CaptureIDs, meta.ID)
	c.Version++
	_ = s.Repo.PutCase(c)
	for _, p := range packets {
		s.Repo.PutPacket(p)
		s.Chain.Add(caseID, "packet", fmt.Sprintf("packet:%d", p.Number), map[string]string{"digest": p.Digest})
	}
	flows := s.extractFlows(meta.ID, packets)
	for _, f := range flows {
		s.Repo.PutFlow(f)
		ev := s.Chain.Add(caseID, "flow", f.ID, map[string]string{"protocol": f.Key.Protocol})
		c.EvidenceIDs = append(c.EvidenceIDs, ev.ID)
	}
	c.Version++
	_ = s.Repo.PutCase(c)
	return meta, flows, nil
}
func (s *Service) extractFlows(cid string, ps []domain.Packet) []domain.Flow {
	m := map[string]domain.Flow{}
	for _, p := range ps {
		key := fmt.Sprintf("unknown/%d", p.LinkType)
		f := m[key]
		if f.ID == "" {
			f = domain.Flow{ID: ids.New("flow"), CaptureID: cid, Key: domain.FlowKey{Protocol: "UNKNOWN"}, FirstSeen: p.Timestamp, Metadata: map[string]string{}}
		}
		f.Packets++
		f.Bytes += int64(len(p.Payload))
		if p.Timestamp.Before(f.FirstSeen) {
			f.FirstSeen = p.Timestamp
		}
		if p.Timestamp.After(f.LastSeen) {
			f.LastSeen = p.Timestamp
		}
		m[key] = f
	}
	out := []domain.Flow{}
	for _, f := range m {
		out = append(out, f)
	}
	return out
}
func (s *Service) ListFlows(expr string) []domain.Flow {
	flows := s.Repo.ListFlows()
	if strings.TrimSpace(expr) == "" {
		return flows
	}
	e, err := filter.Parse(expr)
	if err != nil {
		return nil
	}
	out := []domain.Flow{}
	for _, f := range flows {
		if e.Match(f) {
			out = append(out, f)
		}
	}
	return out
}
func (s *Service) Seal(caseID string) (domain.Case, error) {
	c, ok := s.Repo.GetCase(caseID)
	if !ok {
		return c, fmt.Errorf("case_not_found")
	}
	if c.Status == "sealed" {
		return c, nil
	}
	if e := s.Chain.Verify(caseID); e != nil {
		return c, e
	}
	items := s.Chain.List(caseID)
	if len(items) > 0 {
		c.RootHash = items[len(items)-1].Digest
	}
	now := time.Now()
	c.SealedAt = &now
	c.Status = "sealed"
	c.Version++
	if e := s.Repo.PutCase(c); e != nil {
		return c, e
	}
	return c, nil
}
func (s *Service) AddAnnotation(caseID, author, text string) (domain.Case, error) {
	c, ok := s.Repo.GetCase(caseID)
	if !ok {
		return c, fmt.Errorf("case_not_found")
	}
	if c.Status == "sealed" {
		return c, fmt.Errorf("case_sealed")
	}
	c.Annotations = append(c.Annotations, domain.Annotation{ID: ids.New("note"), Author: author, Text: text, CreatedAt: time.Now()})
	c.Version++
	return c, s.Repo.PutCase(c)
}
func (s *Service) CaptureStats(id string) map[string]int64 { return s.Repo.CaptureStats(id) }
