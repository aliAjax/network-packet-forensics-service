package filter

import (
	"example.com/network-forensics/internal/domain"
	"fmt"
	"strings"
)

type Not struct{ Inner Expr }

func (n Not) Match(f domain.Flow) bool { return !n.Inner.Match(f) }
func (n Not) String() string           { return "not " + n.Inner.String() }

type CIDR struct{ Prefix string }

func (c CIDR) Match(f domain.Flow) bool {
	return strings.HasPrefix(f.Key.Src.IP, c.Prefix) || strings.HasPrefix(f.Key.Dst.IP, c.Prefix)
}
func (c CIDR) String() string { return "cidr=" + c.Prefix }

type Metadata struct{ Key, Value string }

func (m Metadata) Match(f domain.Flow) bool { return f.Metadata[m.Key] == m.Value }
func (m Metadata) String() string           { return fmt.Sprintf("metadata.%s=%s", m.Key, m.Value) }
func All(expressions ...Expr) Expr {
	if len(expressions) == 0 {
		return True{}
	}
	out := expressions[0]
	for _, e := range expressions[1:] {
		out = And{Left: out, Right: e}
	}
	return out
}
func Any(expressions ...Expr) Expr {
	if len(expressions) == 0 {
		return True{}
	}
	out := expressions[0]
	for _, e := range expressions[1:] {
		out = Or{Left: out, Right: e}
	}
	return out
}
func Explain(e Expr, f domain.Flow) map[string]any {
	return map[string]any{"expression": e.String(), "matched": e.Match(f), "flow_id": f.ID, "protocol": f.Key.Protocol}
}
