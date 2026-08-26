package domain

import "fmt"

var captureTransitions = map[string]map[string]bool{"created": {"parsing": true, "rejected": true}, "parsing": {"parsed": true, "rejected": true}, "parsed": {"indexed": true, "expired": true}, "indexed": {"expired": true}, "rejected": {}, "expired": {}}
var caseTransitions = map[string]map[string]bool{"opened": {"collecting": true, "triaged": true, "sealed": true}, "collecting": {"triaged": true, "sealed": true}, "triaged": {"sealed": true}, "sealed": {"exported": true, "expired": true}, "exported": {"expired": true}, "expired": {}}

func CanCaptureTransition(from, to string) bool { return captureTransitions[from][to] }
func CanCaseTransition(from, to string) bool    { return caseTransitions[from][to] }
func TransitionCapture(c Capture, to string) (Capture, error) {
	if !CanCaptureTransition(c.Status, to) {
		return c, fmt.Errorf("capture_transition_invalid:%s_to_%s", c.Status, to)
	}
	c.Status = to
	return c, nil
}
func TransitionCase(c Case, to string) (Case, error) {
	if !CanCaseTransition(c.Status, to) {
		return c, fmt.Errorf("case_transition_invalid:%s_to_%s", c.Status, to)
	}
	c.Status = to
	return c, nil
}
