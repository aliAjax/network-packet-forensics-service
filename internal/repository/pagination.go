package repository

import "example.com/network-forensics/internal/domain"

type Cursor struct {
	LastID string
	Limit  int
}

func (r *Memory) PageFlows(c Cursor) ([]domain.Flow, Cursor) {
	flows := r.ListFlows()
	start := 0
	if c.LastID != "" {
		for i, f := range flows {
			if f.ID == c.LastID {
				start = i + 1
				break
			}
		}
	}
	limit := c.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	end := start + limit
	if end > len(flows) {
		end = len(flows)
	}
	next := Cursor{}
	if end < len(flows) {
		next.LastID = flows[end-1].ID
		next.Limit = limit
	}
	return flows[start:end], next
}
func EncodeCursor(c Cursor) string            { return c.LastID }
func DecodeCursor(s string, limit int) Cursor { return Cursor{LastID: s, Limit: limit} }
