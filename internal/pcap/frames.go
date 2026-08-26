package pcap

import (
	"encoding/binary"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"net"
)

type Frame struct {
	SrcIP, DstIP     string
	SrcPort, DstPort uint16
	Protocol         string
	Payload          []byte
	Flags            byte
}

func DecodeEthernet(p domain.Packet) (Frame, error) {
	if len(p.Payload) < 14 {
		return Frame{}, fmt.Errorf("ethernet_header_short")
	}
	eth := binary.BigEndian.Uint16(p.Payload[12:14])
	if eth == 0x0800 {
		return decodeIPv4(p.Payload[14:])
	}
	if eth == 0x86dd {
		return decodeIPv6(p.Payload[14:])
	}
	return Frame{}, fmt.Errorf("ethernet_type_unsupported")
}
func decodeIPv4(b []byte) (Frame, error) {
	if len(b) < 20 {
		return Frame{}, fmt.Errorf("ipv4_header_short")
	}
	ihl := int(b[0]&15) * 4
	if ihl < 20 || ihl > len(b) {
		return Frame{}, fmt.Errorf("ipv4_ihl_invalid")
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total < ihl || total > len(b) {
		total = len(b)
	}
	proto := b[9]
	src := net.IP(b[12:16]).String()
	dst := net.IP(b[16:20]).String()
	return decodeTransport(src, dst, proto, b[ihl:total])
}
func decodeIPv6(b []byte) (Frame, error) {
	if len(b) < 40 {
		return Frame{}, fmt.Errorf("ipv6_header_short")
	}
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	if 40+plen > len(b) {
		plen = len(b) - 40
	}
	src := net.IP(b[8:24]).String()
	dst := net.IP(b[24:40]).String()
	return decodeTransport(src, dst, b[6], b[40:40+plen])
}
func decodeTransport(src, dst string, proto byte, b []byte) (Frame, error) {
	f := Frame{SrcIP: src, DstIP: dst, Protocol: fmt.Sprintf("%d", proto), Payload: b}
	switch proto {
	case 6:
		f.Protocol = "TCP"
		if len(b) >= 20 {
			f.SrcPort = binary.BigEndian.Uint16(b)
			f.DstPort = binary.BigEndian.Uint16(b[2:])
			off := int(b[12]>>4) * 4
			if off <= len(b) {
				f.Payload = b[off:]
				f.Flags = b[13]
			}
		}
	case 17:
		f.Protocol = "UDP"
		if len(b) >= 8 {
			f.SrcPort = binary.BigEndian.Uint16(b)
			f.DstPort = binary.BigEndian.Uint16(b[2:])
			f.Payload = b[8:]
		}
	}
	return f, nil
}
