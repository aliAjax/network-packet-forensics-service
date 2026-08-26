package limits

import (
	"io"
	"strings"
	"testing"
)

func TestReaderRespectsLimit(t *testing.T) {
	r := NewReader(strings.NewReader("hello"), 3)
	buf := make([]byte, 5)
	n, err := r.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 bytes, got %d (limit was not respected)", n)
	}
	if r.Remaining() != 0 {
		t.Fatalf("expected remaining 0, got %d", r.Remaining())
	}
}
