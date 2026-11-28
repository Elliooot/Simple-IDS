package main

// HTTP API and static files.
//
//	GET /api/overview?from&to&window&src&dest&sid&source&priority&top&recent
//	GET /api/alerts?...filter...&offset&limit
//	GET /api/stats?from&to&window&points
//	GET /api/status
//
// Times are RFC 3339. Everything is read-only; only GET and HEAD are
// accepted. The page is served with a strict Content-Security-Policy
// and renders log data with textContent only: the payload in an alert
// is attacker-controlled.

import (
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

type Server struct {
	Store    *Store
	Follower *Follower
	Started  time.Time
	// AllowedHosts, when non-empty, lists the Host header values
	// accepted (without port): protects a loopback-only dashboard from
	// DNS rebinding.
	AllowedHosts map[string]bool
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/overview", s.overview)
	mux.HandleFunc("/api/alerts", s.alerts)
	mux.HandleFunc("/api/stats", s.stats)
	mux.HandleFunc("/api/status", s.status)
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(sub))
	mux.Handle("/", files)
	return s.guard(mux)
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if len(s.AllowedHosts) > 0 && !s.AllowedHosts[strings.ToLower(hostOnly(r.Host))] {
			http.Error(w, "unexpected Host header", http.StatusMisdirectedRequest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type badRequest struct{ msg string }

func (e badRequest) Error() string { return e.msg }

func parseTimeParam(q url.Values, name string) (time.Time, error) {
	v := q.Get(name)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, badRequest{name + ": expected an RFC 3339 time"}
	}
	return t.UTC(), nil
}

func parseIntParam(q url.Values, name string, def, lo, hi int) (int, error) {
	v := q.Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, badRequest{name + ": expected an integer in [" + strconv.Itoa(lo) + ", " +
			strconv.Itoa(hi) + "]"}
	}
	return n, nil
}

// parseRange reads from/to, or window=DURATION (e.g. 15m, 24h): the
// last DURATION before the newest event in the log. Relative to the
// data, not the clock, so an offline pcap from years ago still works.
func (s *Server) parseRange(q url.Values) (from, to time.Time, err error) {
	if from, err = parseTimeParam(q, "from"); err != nil {
		return
	}
	if to, err = parseTimeParam(q, "to"); err != nil {
		return
	}
	if v := q.Get("window"); v != "" {
		d, perr := time.ParseDuration(v)
		if perr != nil || d <= 0 || d > 10*366*24*time.Hour {
			return from, to, badRequest{"window: expected a positive duration such as 15m or 24h"}
		}
		if !from.IsZero() {
			return from, to, badRequest{"window: cannot be combined with from"}
		}
		end := to
		if end.IsZero() {
			end = s.Store.Last()
		}
		if !end.IsZero() {
			from = end.Add(-d)
		}
	}
	return
}

func (s *Server) parseFilter(q url.Values) (Filter, error) {
	var f Filter
	var err error
	if f.From, f.To, err = s.parseRange(q); err != nil {
		return f, err
	}
	if f.SID, err = parseIntParam(q, "sid", 0, 0, 1<<31-1); err != nil {
		return f, err
	}
	if f.Priority, err = parseIntParam(q, "priority", 0, 0, 255); err != nil {
		return f, err
	}
	f.SrcIP = q.Get("src")
	f.DestIP = q.Get("dest")
	f.Source = q.Get("source")
	if f.Source != "" && f.Source != "signature" && f.Source != "anomaly" {
		return f, badRequest{"source: expected signature or anomaly"}
	}
	return f, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var br badRequest
	code := http.StatusInternalServerError
	if errors.As(err, &br) {
		code = http.StatusBadRequest
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := s.parseFilter(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	top, err := parseIntParam(q, "top", 10, 1, 100)
	if err != nil {
		writeErr(w, err)
		return
	}
	recent, err := parseIntParam(q, "recent", 50, 0, 500)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.Store.Overview(f, top, recent))
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := s.parseFilter(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	offset, err := parseIntParam(q, "offset", 0, 0, 1<<31-1)
	if err != nil {
		writeErr(w, err)
		return
	}
	limit, err := parseIntParam(q, "limit", 100, 1, 1000)
	if err != nil {
		writeErr(w, err)
		return
	}
	rows, total := s.Store.Alerts(f, offset, limit)
	writeJSON(w, map[string]any{"alerts": rows, "total": total, "offset": offset})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to, err := s.parseRange(q)
	if err != nil {
		writeErr(w, err)
		return
	}
	points, err := parseIntParam(q, "points", 400, 2, 5000)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.Store.StatsSeries(from, to, points))
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	s.Store.mu.RLock()
	in := s.Store.snapshotIngest()
	s.Store.mu.RUnlock()
	out := map[string]any{"ingest": in, "started": s.Started}
	if s.Follower != nil {
		out["reader"] = s.Follower.Status()
	}
	writeJSON(w, out)
}
