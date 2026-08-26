package protocol

import "testing"

func TestDecodeHTTPHeadersNoPanic(t *testing.T) {
	m, err := DecodeHTTP([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Headers["host"] != "example.com" {
		t.Fatalf("expected host header, got %v", m.Headers)
	}
}

func TestDecodeHTTPContentLength(t *testing.T) {
	m, err := DecodeHTTP([]byte("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n"))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.BodyLength != 42 {
		t.Fatalf("expected body length 42, got %d", m.BodyLength)
	}
}
