package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sync"
	"time"

	"example.com/network-forensics/pkg/ids"
)

type Chain struct {
	mu    sync.Mutex
	items map[string][]domain.EvidenceItem
}

func New() *Chain { return &Chain{items: map[string][]domain.EvidenceItem{}} }
func (c *Chain) Add(caseID, kind, ref string, attrs map[string]string) domain.EvidenceItem {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := ""
	if a := c.items[caseID]; len(a) > 0 {
		prev = a[len(a)-1].Digest
	}
	itemID := ids.New("ev")
	item := domain.EvidenceItem{ID: itemID, CaseID: caseID, Kind: kind, Reference: ref, PreviousDigest: prev, CreatedAt: time.Now()}
	if attrs != nil {
		item.Attributes = make(map[string]string, len(attrs))
		for k, v := range attrs {
			item.Attributes[k] = v
		}
	}
	raw, _ := json.Marshal(struct {
		K, R, P string
		T       time.Time
	}{kind, ref, prev, item.CreatedAt})
	h := sha256.Sum256(append([]byte(prev), raw...))
	item.Digest = hex.EncodeToString(h[:])
	c.items[caseID] = append(c.items[caseID], item)
	return item
}
func (c *Chain) List(caseID string) []domain.EvidenceItem {
	c.mu.Lock()
	defer c.mu.Unlock()
	src := c.items[caseID]
	out := make([]domain.EvidenceItem, len(src))
	copy(out, src)
	return out
}
func (c *Chain) Verify(caseID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	items := c.items[caseID]
	prev := ""
	for _, i := range items {
		if i.PreviousDigest != prev {
			return fmt.Errorf("evidence_chain_break")
		}
		prev = i.Digest
	}
	return nil
}
