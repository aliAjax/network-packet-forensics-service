package evidence

import (
	"sync"
	"testing"
)

func TestChainListIsCopy(t *testing.T) {
	c := New()
	a := c.Add("case-1", "packet", "p:1", map[string]string{"digest": "d1"})
	c.Add("case-1", "packet", "p:2", map[string]string{"digest": "d2"})
	got := c.List("case-1")
	if len(got) != 2 {
		t.Fatalf("expected 2 items, got %d", len(got))
	}
	got[0].ID = "corrupted"
	got[0].Digest = "corrupted"
	again := c.List("case-1")
	if again[0].ID == "corrupted" || again[0].ID != a.ID {
		t.Fatalf("List returned internal slice reference; first ID changed to %q", again[0].ID)
	}
	if again[0].Digest == "corrupted" {
		t.Fatalf("List returned internal slice reference; digest was mutated")
	}
}

func TestChainConcurrentAddUniqueIDs(t *testing.T) {
	c := New()
	const n = 200
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			<-start
			c.Add("case-2", "packet", "p", map[string]string{"k": "v"})
		}(i)
	}
	close(start)
	wg.Wait()
	items := c.List("case-2")
	if len(items) != n {
		t.Fatalf("expected %d items, got %d", n, len(items))
	}
	seen := map[string]bool{}
	for _, it := range items {
		if seen[it.ID] {
			t.Fatalf("duplicate evidence id %q", it.ID)
		}
		seen[it.ID] = true
	}
}
