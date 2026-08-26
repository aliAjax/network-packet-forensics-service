package httptransport

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"example.com/network-forensics/internal/caseapp"
	"example.com/network-forensics/internal/observability"
	"example.com/network-forensics/internal/repository"
)

func TestEvidenceEndpointDoesNotCorruptChain(t *testing.T) {
	svc := caseapp.New(repository.New())
	c, err := svc.CreateCase("demo")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	svc.Chain.Add(c.ID, "packet", "p:1", map[string]string{"digest": "d1"})
	svc.Chain.Add(c.ID, "flow", "f:1", map[string]string{"protocol": "TCP"})
	if err := svc.Chain.Verify(c.ID); err != nil {
		t.Fatalf("pre-verify: %v", err)
	}
	srv := New(svc, &observability.Metrics{})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cases/"+c.ID+"/evidence", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("unexpected status %d body=%s", rec.Code, rec.Body.String())
	}
	if err := svc.Chain.Verify(c.ID); err != nil {
		t.Fatalf("evidence endpoint corrupted the hash chain: %v", err)
	}
}
