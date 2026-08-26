package pcap

import "encoding/binary"

func InternetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
func ChecksumValid(data []byte) bool { return InternetChecksum(data) == 0 }
func IPv4HeaderValid(data []byte) bool {
	if len(data) < 20 || data[0]>>4 != 4 {
		return false
	}
	length := int(data[0]&15) * 4
	return length >= 20 && length <= len(data) && ChecksumValid(data[:length])
}
func EthernetType(data []byte) uint16 {
	if len(data) < 14 {
		return 0
	}
	return binary.BigEndian.Uint16(data[12:14])
}
