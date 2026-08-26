package pcap

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"example.com/network-forensics/internal/domain"
)

const maxPacket = 4 << 20

type GlobalHeader struct {
	Magic        uint32
	VersionMajor uint16
	VersionMinor uint16
	Snaplen      uint32
	Network      uint32
	LittleEndian bool
}
type Reader struct {
	header   GlobalHeader
	r        *bufio.Reader
	packetNo int
	start    time.Time
}

func NewReader(rd io.Reader) (*Reader, error) {
	b := make([]byte, 24)
	if _, e := io.ReadFull(rd, b); e != nil {
		return nil, fmt.Errorf("pcap_header:%w", e)
	}
	magic := binary.LittleEndian.Uint32(b[:4])
	le := true
	var order binary.ByteOrder = binary.LittleEndian
	if magic == 0xd4c3b2a1 {
		le = false
		order = binary.BigEndian
	}
	if magic != 0xa1b2c3d4 && magic != 0xd4c3b2a1 {
		return nil, fmt.Errorf("pcap_magic_invalid")
	}
	h := GlobalHeader{Magic: magic, VersionMajor: order.Uint16(b[4:6]), VersionMinor: order.Uint16(b[6:8]), Snaplen: order.Uint32(b[16:20]), Network: order.Uint32(b[20:24]), LittleEndian: le}
	if h.Snaplen == 0 || h.Snaplen > maxPacket {
		return nil, fmt.Errorf("pcap_snaplen_invalid")
	}
	return &Reader{header: h, r: bufio.NewReader(rd)}, nil
}
func (r *Reader) Header() GlobalHeader { return r.header }
func (r *Reader) Next() (domain.Packet, error) {
	b := make([]byte, 16)
	_, e := io.ReadFull(r.r, b)
	if e != nil {
		return domain.Packet{}, e
	}
	var order binary.ByteOrder = binary.LittleEndian
	if !r.header.LittleEndian {
		order = binary.BigEndian
	}
	sec, usec, caplen, orig := order.Uint32(b[:4]), order.Uint32(b[4:8]), order.Uint32(b[8:12]), order.Uint32(b[12:16])
	if caplen > r.header.Snaplen || caplen > maxPacket || caplen > orig {
		return domain.Packet{}, fmt.Errorf("record_length_invalid")
	}
	payload := make([]byte, caplen)
	if _, e = io.ReadFull(r.r, payload); e != nil {
		return domain.Packet{}, fmt.Errorf("record_payload:%w", e)
	}
	r.packetNo++
	return domain.Packet{Number: r.packetNo, Timestamp: time.Unix(int64(sec), int64(usec)*1000), CapturedLength: caplen, OriginalLength: orig, LinkType: r.header.Network, Payload: payload, Digest: domain.Packet{Payload: payload}.ComputeDigest()}, nil
}
func ReadAll(rd io.Reader, maxPackets int) ([]domain.Packet, domain.Capture, error) {
	r, e := NewReader(rd)
	if e != nil {
		return nil, domain.Capture{}, e
	}
	out := []domain.Packet{}
	var bytes int64
	for len(out) < maxPackets {
		p, e := r.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return out, domain.Capture{}, e
		}
		out = append(out, p)
		bytes += int64(len(p.Payload))
	}
	c := domain.Capture{Format: "pcap", PacketCount: len(out), ByteCount: bytes, StartedAt: time.Time{}, EndedAt: time.Time{}, Status: "parsed"}
	if len(out) > 0 {
		c.StartedAt = out[0].Timestamp
		c.EndedAt = out[len(out)-1].Timestamp
	}
	return out, c, nil
}
