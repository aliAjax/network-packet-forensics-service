package domain

import (
	"fmt"
	"net"
	"strings"
	"time"
)

func ValidateCapture(c Capture) error {
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("capture_name_required")
	}
	if c.Format != "pcap" && c.Format != "pcapng" && c.Format != "" {
		return fmt.Errorf("unsupported_capture_format")
	}
	if c.PacketCount < 0 || c.ByteCount < 0 {
		return fmt.Errorf("capture_count_invalid")
	}
	return nil
}
func ValidatePacket(p Packet, max int) error {
	if p.Number < 1 {
		return fmt.Errorf("packet_number_invalid")
	}
	if p.CapturedLength > uint32(max) {
		return fmt.Errorf("packet_too_large")
	}
	if p.CapturedLength > p.OriginalLength {
		return fmt.Errorf("captured_length_exceeds_original")
	}
	if len(p.Payload) != int(p.CapturedLength) {
		return fmt.Errorf("payload_length_mismatch")
	}
	return nil
}
func ValidateFlow(f Flow) error {
	if f.ID == "" || f.Key.Protocol == "" {
		return fmt.Errorf("flow_identity_required")
	}
	if net.ParseIP(f.Key.Src.IP) == nil || net.ParseIP(f.Key.Dst.IP) == nil {
		return fmt.Errorf("flow_ip_invalid")
	}
	if f.FirstSeen.After(f.LastSeen) && !f.LastSeen.IsZero() {
		return fmt.Errorf("flow_time_order_invalid")
	}
	return nil
}
func IsExpired(t time.Time, ttl time.Duration, now time.Time) bool {
	return !t.IsZero() && now.Sub(t) > ttl
}
func NormalizeProtocol(p string) string { return strings.ToUpper(strings.TrimSpace(p)) }
