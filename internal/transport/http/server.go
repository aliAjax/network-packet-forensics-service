package httptransport

import (
	"encoding/json"
	"example.com/network-forensics/internal/caseapp"
	"example.com/network-forensics/internal/observability"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	App     *caseapp.Service
	Metrics *observability.Metrics
}

func New(a *caseapp.Service, m *observability.Metrics) *Server { return &Server{App: a, Metrics: m} }
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc("/readyz", s.health)
	mux.HandleFunc("/metrics", s.metrics)
	mux.HandleFunc("/api/v1/cases", s.cases)
	mux.HandleFunc("/api/v1/cases/", s.caseAction)
	mux.HandleFunc("/api/v1/cases/report/", s.report)
	mux.HandleFunc("/api/v1/flows", s.flows)
	mux.HandleFunc("/api/v1/captures/ingest", s.ingest)
	mux.HandleFunc("/api/v1/captures/", s.captureAction)
	return withRequestID(withBodyLimit(logging(mux, s.Metrics), 16<<20))
}
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{"status": "ok", "time": time.Now().UTC()})
}
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) { write(w, 200, s.Metrics.Snapshot()) }
func (s *Server) cases(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		write(w, 200, s.App.Repo.ListCases())
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if e := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); e != nil {
		errorJSON(w, 400, e.Error())
		return
	}
	c, e := s.App.CreateCase(in.Name)
	if e != nil {
		errorJSON(w, 400, e.Error())
		return
	}
	write(w, 201, c)
}
func (s *Server) caseAction(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/cases/")
	parts := strings.Split(path, "/")
	id := parts[0]
	if len(parts) == 1 {
		c, ok := s.App.Repo.GetCase(id)
		if !ok {
			errorJSON(w, 404, "case_not_found")
			return
		}
		write(w, 200, c)
		return
	}
	switch parts[1] {
	case "seal":
		if r.Method != http.MethodPost {
			errorJSON(w, 405, "method_not_allowed")
			return
		}
		c, e := s.App.Seal(id)
		if e != nil {
			errorJSON(w, 409, e.Error())
			return
		}
		write(w, 200, c)
	case "annotate":
		var in struct{ Author, Text string }
		json.NewDecoder(r.Body).Decode(&in)
		c, e := s.App.AddAnnotation(id, in.Author, in.Text)
		if e != nil {
			errorJSON(w, 409, e.Error())
			return
		}
		write(w, 200, c)
	case "evidence":
		write(w, 200, s.App.Chain.List(id))
	case "report":
		s.report(w, r)
	default:
		errorJSON(w, 404, "action_not_found")
	}
}
func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	caseID := r.URL.Query().Get("case_id")
	if caseID == "" {
		errorJSON(w, 400, "case_id_required")
		return
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if e != nil {
		errorJSON(w, 400, e.Error())
		return
	}
	c, flows, e := s.App.IngestPCAP(caseID, b)
	if e != nil {
		errorJSON(w, 400, e.Error())
		return
	}
	s.Metrics.Packets.Add(int64(c.PacketCount))
	s.Metrics.Flows.Add(int64(len(flows)))
	write(w, 202, map[string]any{"capture": c, "flows": flows})
}
func (s *Server) captureAction(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/captures/")
	parts := strings.Split(path, "/")
	id := parts[0]
	if len(parts) == 2 && parts[1] == "stats" {
		stats := s.App.CaptureStats(id)
		write(w, 200, map[string]any{"capture_id": id, "stats": stats})
		return
	}
	errorJSON(w, 404, "capture_action_not_found")
}
func (s *Server) flows(w http.ResponseWriter, r *http.Request) {
	expr := r.URL.Query().Get("filter")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	f := s.App.ListFlows(expr)
	if len(f) > limit {
		f = f[:limit]
	}
	write(w, 200, map[string]any{"items": f, "count": len(f)})
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func errorJSON(w http.ResponseWriter, status int, msg string) {
	write(w, status, map[string]any{"code": msg, "message": msg})
}
func logging(next http.Handler, m *observability.Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.Requests.Add(1); next.ServeHTTP(w, r) })
}
