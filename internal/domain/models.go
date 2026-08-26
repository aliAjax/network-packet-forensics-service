package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

type Capture struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Source      string    `json:"source"`
	Format      string    `json:"format"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	PacketCount int       `json:"packet_count"`
	ByteCount   int64     `json:"byte_count"`
	Digest      string    `json:"digest"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

type Packet struct {
	Number         int       `json:"number"`
	Timestamp      time.Time `json:"timestamp"`
	OriginalLength uint32    `json:"original_length"`
	CapturedLength uint32    `json:"captured_length"`
	LinkType       uint32    `json:"link_type"`
	Payload        []byte    `json:"-"`
	Digest         string    `json:"digest"`
	Malformed      bool      `json:"malformed"`
	Reason         string    `json:"reason,omitempty"`
}

type Endpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}
type FlowKey struct {
	Src      Endpoint `json:"src"`
	Dst      Endpoint `json:"dst"`
	Protocol string   `json:"protocol"`
}

type Flow struct {
	ID        string            `json:"id"`
	CaptureID string            `json:"capture_id"`
	Key       FlowKey           `json:"key"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	Packets   int               `json:"packets"`
	Bytes     int64             `json:"bytes"`
	State     string            `json:"state"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

type Conversation struct {
	ID        string    `json:"id"`
	FlowIDs   []string  `json:"flow_ids"`
	Protocols []string  `json:"protocols"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	Summary   string    `json:"summary"`
}

type Case struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Status      string       `json:"status"`
	CaptureIDs  []string     `json:"capture_ids"`
	EvidenceIDs []string     `json:"evidence_ids"`
	Annotations []Annotation `json:"annotations,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	SealedAt    *time.Time   `json:"sealed_at,omitempty"`
	RootHash    string       `json:"root_hash,omitempty"`
	Version     int64        `json:"version"`
}

type Annotation struct {
	ID        string    `json:"id"`
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}
type EvidenceItem struct {
	ID             string            `json:"id"`
	CaseID         string            `json:"case_id"`
	Kind           string            `json:"kind"`
	Reference      string            `json:"reference"`
	Digest         string            `json:"digest"`
	PreviousDigest string            `json:"previous_digest"`
	CreatedAt      time.Time         `json:"created_at"`
	Attributes     map[string]string `json:"attributes,omitempty"`
}
type Verdict struct {
	FlowID         string   `json:"flow_id"`
	Classification string   `json:"classification"`
	Confidence     float64  `json:"confidence"`
	Reasons        []string `json:"reasons"`
}

func (p Packet) ComputeDigest() string {
	h := sha256.Sum256(p.Payload)
	return hex.EncodeToString(h[:])
}
func (f FlowKey) Canonical() string {
	return fmt.Sprintf("%s:%d>%s:%d/%s", f.Src.IP, f.Src.Port, f.Dst.IP, f.Dst.Port, strings.ToLower(f.Protocol))
}
func (f FlowKey) Reverse() FlowKey { return FlowKey{Src: f.Dst, Dst: f.Src, Protocol: f.Protocol} }
func (f FlowKey) Normalized() FlowKey {
	a, ae := netip.ParseAddr(f.Src.IP)
	e, ee := netip.ParseAddr(f.Dst.IP)
	if ae == nil && ee == nil && a.IsValid() && e.IsValid() && a.Compare(e) > 0 {
		return f.Reverse()
	}
	return f
}
func (c Case) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("case_id_required")
	}
	if c.Status == "" {
		return fmt.Errorf("case_status_required")
	}
	if c.Status == "sealed" && c.SealedAt == nil {
		return fmt.Errorf("sealed_at_required")
	}
	return nil
}
func StableJSON(v any) []byte { b, _ := json.Marshal(v); return b }

type MemoryIndex struct {
	mu            sync.RWMutex
	Flows         map[string]Flow
	Packets       map[int]Packet
	Conversations map[string]Conversation
}

func NewMemoryIndex() *MemoryIndex {
	return &MemoryIndex{
		Flows:         map[string]Flow{},
		Packets:       map[int]Packet{},
		Conversations: map[string]Conversation{},
	}
}
func (i *MemoryIndex) PutFlow(f Flow) { i.mu.Lock(); defer i.mu.Unlock(); i.Flows[f.ID] = f }
func (i *MemoryIndex) ListFlows() []Flow {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]Flow, 0, len(i.Flows))
	for _, f := range i.Flows {
		out = append(out, f)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].FirstSeen.Before(out[b].FirstSeen) })
	return out
}
func (i *MemoryIndex) PutPacket(p Packet) { i.mu.Lock(); defer i.mu.Unlock(); i.Packets[p.Number] = p }
func (i *MemoryIndex) PutConversation(c Conversation) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.Conversations[c.ID] = c
}
