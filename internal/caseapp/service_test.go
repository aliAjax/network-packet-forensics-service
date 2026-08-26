package caseapp

import (
	"encoding/binary"
	"testing"

	"example.com/network-forensics/internal/repository"
)

func buildPCAP(payloads ...[]byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:4], 0xa1b2c3d4) // magic
	binary.LittleEndian.PutUint16(b[4:6], 2)          // major
	binary.LittleEndian.PutUint16(b[6:8], 4)          // minor
	binary.LittleEndian.PutUint32(b[16:20], 65535)    // snaplen
	binary.LittleEndian.PutUint32(b[20:24], 1)        // network (ethernet)
	for i, p := range payloads {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], uint32(1700000000+i))
		binary.LittleEndian.PutUint32(rec[4:8], 0)
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(p)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(p)))
		b = append(b, rec...)
		b = append(b, p...)
	}
	return b
}

func TestIngestEvidenceAttributesDistinct(t *testing.T) {
	s := New(repository.New())
	c, err := s.CreateCase("demo")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	data := buildPCAP([]byte("packet-one"), []byte("packet-two"), []byte("packet-three"))
	if _, _, err := s.IngestPCAP(c.ID, data); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	items := s.Chain.List(c.ID)
	digests := map[string]int{}
	for _, it := range items {
		if it.Kind != "packet" {
			continue
		}
		d := it.Attributes["digest"]
		digests[d]++
	}
	if len(digests) != 3 {
		t.Fatalf("expected 3 distinct packet digests, got %d distinct among %v", len(digests), digests)
	}
	for d, n := range digests {
		if n != 1 {
			t.Fatalf("digest %q repeated %d times; evidence attributes share the same map", d, n)
		}
	}
}
