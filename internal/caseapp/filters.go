package caseapp

import (
	"example.com/network-forensics/internal/domain"
	"example.com/network-forensics/internal/filter"
	"fmt"
	"time"
)

type FlowFilter struct {
	Protocol     string
	Port         uint16
	Since, Until time.Time
	Limit        int
}

func (f FlowFilter) Expr() filter.Expr {
	var xs []filter.Expr
	if f.Protocol != "" {
		xs = append(xs, filter.Protocol{Value: f.Protocol})
	}
	if f.Port > 0 {
		xs = append(xs, filter.Port{Value: f.Port})
	}
	return filter.All(xs...)
}
func (s *Service) QueryFlowFilter(f FlowFilter) []domain.Flow {
	expr := f.Expr()
	out := []domain.Flow{}
	for _, flow := range s.Repo.ListFlows() {
		if !expr.Match(flow) {
			continue
		}
		if !f.Since.IsZero() && flow.LastSeen.Before(f.Since) {
			continue
		}
		if !f.Until.IsZero() && flow.FirstSeen.After(f.Until) {
			continue
		}
		out = append(out, flow)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out
}
func ValidateFilter(f FlowFilter) error {
	if f.Limit < 0 || f.Limit > 1000 {
		return fmt.Errorf("flow_limit_invalid")
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Since.After(f.Until) {
		return fmt.Errorf("flow_time_range_invalid")
	}
	return nil
}
