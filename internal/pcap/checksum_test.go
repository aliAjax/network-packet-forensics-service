package pcap

import "testing"

func TestInternetChecksumBoundary(t *testing.T) {
	got := InternetChecksum([]byte{0x00, 0x01, 0x00, 0x02})
	if got != 0xFFFC {
		t.Fatalf("expected checksum 0xFFFC, got 0x%04X", got)
	}
}
