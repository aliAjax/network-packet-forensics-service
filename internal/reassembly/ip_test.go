package reassembly

import "testing"

func TestFragmentSetAssemblePlacesAtOffset(t *testing.T) {
	s := &FragmentSet{}
	if err := s.Add(Fragment{Offset: 0, More: true, Payload: []byte("AAAA1111")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(Fragment{Offset: 1, More: false, Payload: []byte("BBBB")}); err != nil {
		t.Fatal(err)
	}
	if !s.Complete() {
		t.Fatal("fragment set not complete")
	}
	out := s.Assemble()
	if len(out) != 12 {
		t.Fatalf("expected assembled length 12, got %d (%q)", len(out), out)
	}
	if string(out[0:8]) != "AAAA1111" || string(out[8:12]) != "BBBB" {
		t.Fatalf("fragments assembled at wrong offset: %q", out)
	}
}
