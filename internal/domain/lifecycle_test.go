package domain

import "testing"

func TestCaseTransitionTriagedToSealed(t *testing.T) {
	if !CanCaseTransition("triaged", "sealed") {
		t.Fatal("triaged -> sealed should be allowed")
	}
}

func TestCaptureTransitionParsedToIndexed(t *testing.T) {
	if !CanCaptureTransition("parsed", "indexed") {
		t.Fatal("parsed -> indexed should be allowed")
	}
}

func TestCanCaseTransitionUsesCaseTable(t *testing.T) {
	if !CanCaseTransition("opened", "sealed") {
		t.Fatal("opened -> sealed should be allowed by the case transition table")
	}
}

func TestTransitionCaseRejectsInvalid(t *testing.T) {
	c := Case{Status: "sealed"}
	if _, err := TransitionCase(c, "opened"); err == nil {
		t.Fatal("sealed -> opened should be rejected")
	}
}
