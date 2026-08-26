package protocol

import (
	"fmt"
	"net/url"
	"strings"
)

type URLMetadata struct {
	Scheme, Host, Path string
	Port               string
	QueryKeys          []string
	Redirect           bool
}

func ParseURL(raw string) (URLMetadata, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return URLMetadata{}, e
	}
	if u.Host == "" || u.Scheme == "" {
		return URLMetadata{}, fmt.Errorf("url_host_required")
	}
	keys := make([]string, 0)
	for k := range u.Query() {
		keys = append(keys, k)
	}
	return URLMetadata{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Hostname()), Path: u.EscapedPath(), Port: u.Port(), QueryKeys: keys}, nil
}
func SanitizeURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", e
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}
func IsRedirect(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}
