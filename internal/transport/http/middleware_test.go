package httptransport

import (
	"net/http/httptest"
	"testing"
)

func TestResponseWriterBytesAccumulate(t *testing.T) {
	rw := &responseWriter{ResponseWriter: httptest.NewRecorder()}
	rw.Write([]byte("ab"))
	rw.Write([]byte("cd"))
	if rw.bytes != 4 {
		t.Fatalf("expected 4 accumulated bytes, got %d", rw.bytes)
	}
}

func TestResponseWriterStatusTracked(t *testing.T) {
	rw := &responseWriter{ResponseWriter: httptest.NewRecorder()}
	rw.WriteHeader(404)
	if rw.status != 404 {
		t.Fatalf("expected status 404, got %d", rw.status)
	}
}
