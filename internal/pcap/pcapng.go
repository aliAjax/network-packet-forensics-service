package pcap

import (
	"encoding/binary"
	"example.com/network-forensics/internal/domain"
	"fmt"
	"io"
)

const sectionHeader uint32 = 0x0a0d0d0a
const enhancedPacket uint32 = 0x00000006

func ReadPCAPNG(rd io.Reader, maxBlocks int) ([]domain.Packet, error) {
	out := []domain.Packet{}
	var no int
	for len(out) < maxBlocks {
		h := make([]byte, 12)
		if _, e := io.ReadFull(rd, h); e != nil {
			return out, e
		}
		typ := binary.LittleEndian.Uint32(h[:4])
		ln := binary.LittleEndian.Uint32(h[4:8])
		if ln < 12 || ln > 16<<20 {
			return out, fmt.Errorf("pcapng_block_length_invalid")
		}
		body := make([]byte, ln-12)
		if _, e := io.ReadFull(rd, body); e != nil {
			return out, e
		}
		if typ == sectionHeader {
			continue
		}
		if typ != enhancedPacket {
			continue
		}
		if len(body) < 20 {
			continue
		}
		caplen := binary.LittleEndian.Uint32(body[12:16])
		orig := binary.LittleEndian.Uint32(body[16:20])
		if caplen > 4<<20 || 20+int(caplen) > len(body) {
			continue
		}
		payload := append([]byte(nil), body[20:20+caplen]...)
		no++
		out = append(out, domain.Packet{Number: no, CapturedLength: caplen, OriginalLength: orig, Payload: payload, Digest: domain.Packet{Payload: payload}.ComputeDigest()})
	}
	return out, nil
}
