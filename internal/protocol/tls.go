package protocol

import (
	"encoding/binary"
	"fmt"
)

type TLSHello struct {
	Version      uint16
	RandomDigest string
	ServerName   string
	ALPN         []string
}

func DecodeTLSClientHello(b []byte) (TLSHello, error) {
	if len(b) < 5 || b[0] != 22 {
		return TLSHello{}, fmt.Errorf("tls_record_invalid")
	}
	ln := int(binary.BigEndian.Uint16(b[3:]))
	if ln+5 > len(b) || ln < 4 {
		return TLSHello{}, fmt.Errorf("tls_record_length_invalid")
	}
	if b[5] != 1 {
		return TLSHello{}, fmt.Errorf("tls_not_client_hello")
	}
	if len(b) < 43 {
		return TLSHello{}, fmt.Errorf("tls_hello_short")
	}
	return TLSHello{Version: binary.BigEndian.Uint16(b[9:]), RandomDigest: fmt.Sprintf("%x", b[11:43])}, nil
}
