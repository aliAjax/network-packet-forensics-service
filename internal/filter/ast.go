package filter

import (
	"example.com/network-forensics/internal/domain"
	"fmt"
	"strings"
)

type Expr interface {
	Match(domain.Flow) bool
	String() string
}
type True struct{}

func (True) Match(domain.Flow) bool { return true }
func (True) String() string         { return "true" }

type Protocol struct{ Value string }

func (p Protocol) Match(f domain.Flow) bool { return strings.EqualFold(f.Key.Protocol, p.Value) }
func (p Protocol) String() string           { return "protocol=" + p.Value }

type Port struct{ Value uint16 }

func (p Port) Match(f domain.Flow) bool {
	return f.Key.Src.Port == p.Value || f.Key.Dst.Port == p.Value
}
func (p Port) String() string { return fmt.Sprintf("port=%d", p.Value) }

type And struct{ Left, Right Expr }

func (a And) Match(f domain.Flow) bool { return a.Left.Match(f) && a.Right.Match(f) }
func (a And) String() string           { return "(" + a.Left.String() + " and " + a.Right.String() + ")" }

type Or struct{ Left, Right Expr }

func (a Or) Match(f domain.Flow) bool { return a.Left.Match(f) || a.Right.Match(f) }
func (a Or) String() string           { return "(" + a.Left.String() + " or " + a.Right.String() + ")" }
func Parse(s string) (Expr, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "true" {
		return True{}, nil
	}
	parts := strings.SplitN(s, "=", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("filter_invalid")
	}
	switch strings.ToLower(parts[0]) {
	case "protocol":
		return Protocol{Value: parts[1]}, nil
	case "port":
		var n uint16
		if _, e := fmt.Sscan(parts[1], &n); e != nil {
			return nil, fmt.Errorf("filter_port_invalid")
		}
		return Port{Value: n}, nil
	}
	return nil, fmt.Errorf("filter_field_unknown")
}
