package protocol

import (
	"encoding/binary"
	"testing"
)

func TestDecodeDNSQuestionError(t *testing.T) {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:6], 1) // qd=1, no question bytes
	if _, err := DecodeDNS(b); err == nil {
		t.Fatal("truncated question was silently accepted")
	}
}

func TestDecodeDNSAnswerError(t *testing.T) {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[6:8], 1) // an=1, no answer bytes
	if _, err := DecodeDNS(b); err == nil {
		t.Fatal("truncated answer was silently accepted")
	}
}

func TestDNSNameDepth(t *testing.T) {
	b := []byte{}
	for i := 0; i < 10; i++ {
		b = append(b, 1, byte('a'+i))
	}
	b = append(b, 0)
	if _, _, err := name(b, 0); err != nil {
		t.Fatalf("valid 10-label name was rejected: %v", err)
	}
}

func TestDecodeDNSHeaderShort(t *testing.T) {
	b := make([]byte, 11)
	if _, err := DecodeDNS(b); err == nil {
		t.Fatal("short DNS header was silently accepted")
	}
}
