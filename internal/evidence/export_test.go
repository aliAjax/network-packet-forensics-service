package evidence

import "testing"

func TestExportReportsBrokenChain(t *testing.T) {
	c := New()
	c.Add("case-1", "packet", "p:1", nil)
	c.Add("case-1", "packet", "p:2", nil)
	c.items["case-1"][1].PreviousDigest = "tampered"
	_, err := c.Export("case-1")
	if err == nil {
		t.Fatal("broken evidence chain was silently exported")
	}
}
