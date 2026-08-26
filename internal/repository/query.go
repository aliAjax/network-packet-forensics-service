package repository

import (
	"example.com/network-forensics/internal/domain"
	"sort"
)

func (r *Memory) QueryFlows(q domain.FlowQuery) []domain.Flow {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []domain.Flow{}
	for _, f := range r.Flows {
		if q.Accept(f) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out
}
func (r *Memory) CaptureStats(id string) map[string]int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var packets, bytes int64
	for _, p := range r.Packets {
		packets++
		bytes += int64(len(p.Payload))
	}
	stats := map[string]int64{"indexed_packets": packets, "indexed_bytes": bytes}
	if c, ok := r.Captures[id]; ok {
		stats["packets"] = int64(c.PacketCount)
		stats["bytes"] = c.ByteCount
	}
	return stats
}
