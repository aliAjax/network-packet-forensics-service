package protocol

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type DNSMessage struct {
	ID        uint16
	Flags     uint16
	Questions []DNSQuestion
	Answers   []DNSAnswer
}
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}
type DNSAnswer struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
}

func DecodeDNS(b []byte) (DNSMessage, error) {
	if len(b) < 10 {
		return DNSMessage{}, fmt.Errorf("dns_header_short")
	}
	m := DNSMessage{ID: binary.BigEndian.Uint16(b), Flags: binary.BigEndian.Uint16(b[2:])}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	pos := 12
	for i := 0; i < qd; i++ {
		n, np, e := name(b, pos)
		if e != nil {
			return m, nil
		}
		pos = np
		if pos+4 > len(b) {
			return m, fmt.Errorf("dns_question_short")
		}
		m.Questions = append(m.Questions, DNSQuestion{Name: n, Type: binary.BigEndian.Uint16(b[pos:]), Class: binary.BigEndian.Uint16(b[pos+2:])})
		pos += 4
	}
	for i := 0; i < an; i++ {
		n, np, e := name(b, pos)
		if e != nil {
			return m, nil
		}
		pos = np
		if pos+10 > len(b) {
			return m, fmt.Errorf("dns_answer_short")
		}
		typ := binary.BigEndian.Uint16(b[pos:])
		ttl := binary.BigEndian.Uint32(b[pos+4:])
		dl := int(binary.BigEndian.Uint16(b[pos+8:]))
		pos += 10
		if pos+dl > len(b) {
			return m, fmt.Errorf("dns_rdata_short")
		}
		m.Answers = append(m.Answers, DNSAnswer{Name: n, Type: typ, TTL: ttl, Data: fmt.Sprintf("%x", b[pos:pos+dl])})
		pos += dl
	}
	return m, nil
}
func name(b []byte, pos int) (string, int, error) {
	parts := []string{}
	seen := map[int]bool{}
	for steps := 0; steps < 8; steps++ {
		if pos >= len(b) {
			return "", pos, fmt.Errorf("dns_name_bounds")
		}
		if seen[pos] {
			return "", pos, fmt.Errorf("dns_pointer_loop")
		}
		seen[pos] = true
		l := int(b[pos])
		if l == 0 {
			return strings.Join(parts, "."), pos + 1, nil
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(b) {
				return "", pos, fmt.Errorf("dns_pointer_short")
			}
			ptr := int(binary.BigEndian.Uint16(b[pos:pos+2]) & 0x3fff)
			n, _, e := name(b, ptr)
			if e != nil {
				return "", pos, e
			}
			parts = append(parts, n)
			return strings.Join(parts, "."), pos + 2, nil
		}
		if l > 63 || pos+1+l > len(b) {
			return "", pos, fmt.Errorf("dns_label_invalid")
		}
		parts = append(parts, string(b[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return "", pos, fmt.Errorf("dns_name_depth")
}
