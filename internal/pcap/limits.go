package pcap

import "fmt"

type Limits struct {
	MaxPackets      int
	MaxPacketBytes  uint32
	MaxCaptureBytes int64
	MaxHeaderBytes  int
}

func DefaultLimits() Limits {
	return Limits{MaxPackets: 100000, MaxPacketBytes: 4 << 20, MaxCaptureBytes: 16 << 20, MaxHeaderBytes: 64 << 10}
}
func (l Limits) Validate() error {
	if l.MaxPackets < 1 {
		return fmt.Errorf("max_packets_invalid")
	}
	if l.MaxPacketBytes < 64 {
		return fmt.Errorf("max_packet_bytes_invalid")
	}
	if l.MaxCaptureBytes < int64(l.MaxPacketBytes) {
		return fmt.Errorf("max_capture_bytes_invalid")
	}
	if l.MaxHeaderBytes < 24 {
		return fmt.Errorf("max_header_bytes_invalid")
	}
	return nil
}
func (l Limits) AcceptPacket(size uint32, count int, bytes int64) error {
	if size > l.MaxPacketBytes {
		return fmt.Errorf("packet_bytes_limit_exceeded")
	}
	if count >= l.MaxPackets {
		return fmt.Errorf("packet_count_limit_exceeded")
	}
	if bytes+int64(size) > l.MaxCaptureBytes {
		return fmt.Errorf("capture_bytes_limit_exceeded")
	}
	return nil
}
func SafeSlice(b []byte, offset, length, max int) ([]byte, error) {
	if offset < 0 || length < 0 || offset > len(b) || length > len(b)-offset || length > max {
		return nil, fmt.Errorf("slice_bounds_invalid")
	}
	return b[offset : offset+length], nil
}
