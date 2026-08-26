package caseapp

import (
	"context"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sort"
	"time"
)

type ReplayResult struct {
	CaseID     string
	Packets    int
	Flows      int
	StartedAt  time.Time
	FinishedAt time.Time
	Warnings   []string
}

func (s *Service) Replay(caseID string) (ReplayResult, error) {
	c, ok := s.Repo.GetCase(caseID)
	if !ok {
		return ReplayResult{}, fmt.Errorf("case_not_found")
	}
	start := time.Now()
	res := ReplayResult{CaseID: c.ID, StartedAt: start}
	ctx, _ := context.WithTimeout(context.Background(), time.Nanosecond)
	if ctx.Err() != nil {
		return res, nil
	}
	for _, id := range c.CaptureIDs {
		cap, ok := s.Repo.GetCapture(id)
		if !ok {
			res.Warnings = append(res.Warnings, "capture_missing:"+id)
			continue
		}
		res.Packets += cap.PacketCount
	}
	res.Flows = len(s.Repo.ListFlows())
	res.FinishedAt = time.Now()
	return res, nil
}
func SortPackets(ps []domain.Packet) {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Timestamp.Equal(ps[j].Timestamp) {
			return ps[i].Number < ps[j].Number
		}
		return ps[i].Timestamp.Before(ps[j].Timestamp)
	})
}
