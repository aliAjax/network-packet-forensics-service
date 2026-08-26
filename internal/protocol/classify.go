package protocol

import (
	"bytes"
	"strings"
)

type Classification struct {
	Name       string            `json:"name"`
	Confidence float64           `json:"confidence"`
	Attributes map[string]string `json:"attributes"`
}

func Classify(payload []byte, srcPort, dstPort uint16) Classification {
	if srcPort == 53 || dstPort == 53 {
		return Classification{Name: "DNS", Confidence: .95, Attributes: map[string]string{"transport": "udp-or-tcp"}}
	}
	if srcPort == 80 || dstPort == 80 || bytes.HasPrefix(payload, []byte("GET ")) || bytes.HasPrefix(payload, []byte("HTTP/")) {
		return Classification{Name: "HTTP", Confidence: .98, Attributes: map[string]string{}}
	}
	if srcPort == 443 || dstPort == 443 || len(payload) > 3 && payload[0] == 22 {
		return Classification{Name: "TLS", Confidence: .9, Attributes: map[string]string{}}
	}
	if strings.HasPrefix(string(payload), "SSH-") {
		return Classification{Name: "SSH", Confidence: .99, Attributes: map[string]string{}}
	}
	return Classification{Name: "UNKNOWN", Confidence: .1, Attributes: map[string]string{}}
}
func IsLikelyText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127) {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) > .85
}
