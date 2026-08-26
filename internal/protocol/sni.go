package protocol

import (
	"encoding/binary"
	"fmt"
	"strings"
)

func ClientHelloSNI(b []byte) (string, error) {
	if len(b) < 5 || b[0] != 22 {
		return "", fmt.Errorf("tls_record_invalid")
	}
	ln := int(binary.BigEndian.Uint16(b[3:]))
	if ln+5 > len(b) {
		return "", fmt.Errorf("tls_length_invalid")
	}
	for i := 5; i+ln <= len(b)-3; i++ {
		if b[i] == 0 && b[i+1] == 0 && i+5 < len(b) {
			n := int(binary.BigEndian.Uint16(b[i+3:]))
			if i+5+n <= len(b) {
				return strings.TrimSpace(string(b[i+5 : i+5+n])), nil
			}
		}
	}
	return "", fmt.Errorf("tls_sni_missing")
}
func NormalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
