package httptransport

import (
	"example.com/network-forensics/internal/caseapp"
	"net/http"
	"strings"
)

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/cases/")
	id = strings.TrimSuffix(id, "/report")
	if id == "" {
		errorJSON(w, 400, "case_id_required")
		return
	}
	b, e := s.App.ReportJSON(id)
	if e != nil {
		errorJSON(w, 404, e.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(b)
}
func reportDigest(s *caseapp.Service, id string) (string, error) { return s.ReportDigest(id) }
