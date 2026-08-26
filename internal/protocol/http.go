package protocol

import (
	"bufio"
	"bytes"
	"fmt"
	"net/textproto"
	"strconv"
	"strings"
)

type HTTPMessage struct {
	Request    bool
	Method     string
	Path       string
	Status     int
	Headers    map[string]string
	BodyLength int
}

func DecodeHTTP(b []byte) (HTTPMessage, error) {
	m := HTTPMessage{Headers: map[string]string{}}
	br := bufio.NewReader(bytes.NewReader(b))
	line, e := br.ReadString('\n')
	if e != nil {
		return m, fmt.Errorf("http_start:%w", e)
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "HTTP/") {
		p := strings.Fields(line)
		if len(p) < 2 {
			return m, fmt.Errorf("http_status_invalid")
		}
		m.Status, _ = strconv.Atoi(p[1])
	} else {
		p := strings.Fields(line)
		if len(p) < 2 {
			return m, fmt.Errorf("http_request_invalid")
		}
		m.Request = true
		m.Method = p[0]
		m.Path = p[1]
	}
	tp := textproto.NewReader(br)
	h, e := tp.ReadMIMEHeader()
	if e != nil {
		return m, e
	}
	for k, v := range h {
		if len(v) > 0 {
			m.Headers[strings.ToLower(k)] = v[0]
		}
	}
	if n := m.Headers["content-length"]; n != "" {
		m.BodyLength, _ = strconv.Atoi(n)
	}
	return m, nil
}
