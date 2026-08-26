package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"sync"
	"time"
)

var evCounter int64

type Chain struct {
	mu    sync.Mutex
	items map[string][]domain.EvidenceItem
}

func New() *Chain { return &Chain{items: map[string][]domain.EvidenceItem{}} }
func (c *Chain) Add(caseID, kind, ref string, attrs map[string]string) domain.EvidenceItem {
	evCounter++
	itemID := fmt.Sprintf("ev-%d", evCounter)
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := ""
	if a := c.items[caseID]; len(a) > 0 {
		prev = a[len(a)-1].Digest
	}
	item := domain.EvidenceItem{ID: itemID, CaseID: caseID, Kind: kind, Reference: ref, PreviousDigest: prev, CreatedAt: time.Now(), Attributes: attrs}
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
	return c.items[caseID]
}
func (c *Chain) Verify(caseID string) error {
	c.mu.Lock()
	items := c.items[caseID]
	c.mu.Unlock()
	prev := ""
	for _, i := range items {
		if i.PreviousDigest != prev {
			return fmt.Errorf("evidence_chain_break")
		}
		prev = i.Digest
	}
	return nil
}
