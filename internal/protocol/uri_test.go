package protocol

import "testing"

func TestParseURLInvalidError(t *testing.T) {
	if _, err := ParseURL("://"); err == nil {
		t.Fatal("invalid URL was silently accepted")
	}
}

func TestParseURLRequiresScheme(t *testing.T) {
	if _, err := ParseURL("//example.com/path"); err == nil {
		t.Fatal("URL without scheme was silently accepted")
	}
}

func TestParseURLQueryKeysNonNil(t *testing.T) {
	m, err := ParseURL("https://example.com/path")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if m.QueryKeys == nil {
		t.Fatal("QueryKeys should be non-nil for URL without query")
	}
}

func TestSanitizeURLStripsUser(t *testing.T) {
	s, err := SanitizeURL("http://user:pass@example.com/path")
	if err != nil {
		t.Fatalf("sanitize: %v", err)
	}
	if len(s) == 0 {
		t.Fatal("empty result")
	}
	if s != "http://example.com/path" {
		t.Fatalf("expected sanitized URL without userinfo, got %q", s)
	}
}

func TestIsRedirect308(t *testing.T) {
	if !IsRedirect(308) {
		t.Fatal("308 should be a redirect")
	}
}
