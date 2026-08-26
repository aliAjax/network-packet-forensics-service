package repository

import (
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sync"
)

type Memory struct {
	mu       sync.RWMutex
	Captures map[string]domain.Capture
	Cases    map[string]domain.Case
	Flows    map[string]domain.Flow
	Packets  map[int]domain.Packet
	Verdicts map[string]domain.Verdict
}

func New() *Memory {
	return &Memory{
		Captures: map[string]domain.Capture{},
		Cases:    map[string]domain.Case{},
		Flows:    map[string]domain.Flow{},
		Packets:  map[int]domain.Packet{},
		Verdicts: map[string]domain.Verdict{},
	}
}
func (r *Memory) PutCapture(c domain.Capture) { r.mu.Lock(); defer r.mu.Unlock(); r.Captures[c.ID] = c }
func (r *Memory) GetCapture(id string) (domain.Capture, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.Captures[id]
	return c, ok
}
func (r *Memory) ListCaptures() []domain.Capture {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []domain.Capture{}
	for _, c := range r.Captures {
		out = append(out, c)
	}
	return out
}
func (r *Memory) PutCase(c domain.Case) error {
	if e := c.Validate(); e != nil {
		return e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.Cases[c.ID]; ok && c.Version == 0 {
		return fmt.Errorf("case_exists")
	}
	r.Cases[c.ID] = c
	return nil
}
func (r *Memory) GetCase(id string) (domain.Case, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.Cases[id]
	return c, ok
}
func (r *Memory) ListCases() []domain.Case {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []domain.Case{}
	for _, c := range r.Cases {
		out = append(out, c)
	}
	return out
}
func (r *Memory) PutFlow(f domain.Flow) { r.mu.Lock(); defer r.mu.Unlock(); r.Flows[f.ID] = f }
func (r *Memory) ListFlows() []domain.Flow {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []domain.Flow{}
	for _, f := range r.Flows {
		out = append(out, f)
	}
	return out
}
func (r *Memory) PutPacket(p domain.Packet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Packets[p.Number] = p
}
func (r *Memory) PutVerdict(v domain.Verdict) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Verdicts[v.FlowID] = v
}
func (r *Memory) GetVerdict(id string) (domain.Verdict, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.Verdicts[id]
	return v, ok
}
