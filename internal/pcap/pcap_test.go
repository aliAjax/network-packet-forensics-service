package pcap

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func globalHeader() []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(b[4:6], 2)
	binary.LittleEndian.PutUint16(b[6:8], 4)
	binary.LittleEndian.PutUint32(b[16:20], 65535)
	binary.LittleEndian.PutUint32(b[20:24], 1)
	return b
}

func TestNewReaderRejectsOversizeSnaplen(t *testing.T) {
	buf := globalHeader()
	binary.LittleEndian.PutUint32(buf[16:20], 10<<20)
	if _, err := NewReader(bytes.NewReader(buf)); err == nil {
		t.Fatal("oversized snaplen was accepted")
	}
}

func TestNextRejectsCapturedOverOriginal(t *testing.T) {
	buf := globalHeader()
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:4], 1700000000)
	binary.LittleEndian.PutUint32(rec[8:12], 100)
	binary.LittleEndian.PutUint32(rec[12:16], 50)
	buf = append(buf, rec...)
	buf = append(buf, make([]byte, 100)...)
	r, err := NewReader(bytes.NewReader(buf))
	if err != nil {
		t.Fatalf("new reader: %v", err)
	}
	if _, err := r.Next(); err == nil {
		t.Fatal("caplen > orig was accepted")
	}
}

func TestReadAllReportsError(t *testing.T) {
	buf := globalHeader()
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:4], 1700000000)
	binary.LittleEndian.PutUint32(rec[8:12], 10)
	binary.LittleEndian.PutUint32(rec[12:16], 10)
	buf = append(buf, rec...)
	buf = append(buf, []byte{1, 2, 3}...)
	if _, _, err := ReadAll(bytes.NewReader(buf), 1000); err == nil {
		t.Fatal("truncated payload was silently accepted")
	}
}

func TestAcceptPacketOversize(t *testing.T) {
	l := Limits{MaxPackets: 1000, MaxPacketBytes: 100, MaxCaptureBytes: 100000, MaxHeaderBytes: 1024}
	if err := l.AcceptPacket(101, 0, 0); err == nil {
		t.Fatal("oversized packet was silently accepted")
	}
}

func TestNewReaderRejectsInvalidMagic(t *testing.T) {
	buf := make([]byte, 24)
	binary.LittleEndian.PutUint32(buf[0:4], 0xdeadbeef)
	binary.LittleEndian.PutUint32(buf[16:20], 65535)
	if _, err := NewReader(bytes.NewReader(buf)); err == nil {
		t.Fatal("invalid magic was accepted")
	}
}
