package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) (*Server, http.Handler) {
	s := fixtureStore(t)
	// An alert whose payload and message try to inject markup.
	s.AddLine([]byte(`{"timestamp":"2023-11-14T22:16:00.000000Z","flow_id":9,"event_type":"alert",` +
		`"src_ip":"10.6.6.6","src_port":1,"dest_ip":"10.0.0.1","dest_port":80,"proto":"TCP",` +
		`"alert":{"action":"alert","sid":4242,"rev":0,"priority":1,"source":"signature",` +
		`"msg":"<img src=x onerror=alert(1)>"},"payload":"</script><script>alert(1)</script>",` +
		`"payload_truncated":false}`))
	srv := &Server{Store: s, Started: time.Now(),
		AllowedHosts: allowedHosts(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, "ids.lan")}
	return srv, srv.Handler()
}

func get(t *testing.T, h http.Handler, target string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Host = "127.0.0.1:8080"
	for _, m := range mod {
		m(req)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func decode[T any](t *testing.T, rr *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAPIOverview(t *testing.T) {
	_, h := testServer(t)
	ov := decode[Overview](t, get(t, h, "/api/overview"))
	if ov.Totals.Alerts != 227 || len(ov.TopSources) != 3 || len(ov.Recent) != 50 {
		t.Fatalf("totals %+v, %d sources, %d recent", ov.Totals, len(ov.TopSources), len(ov.Recent))
	}
	ov = decode[Overview](t, get(t, h, "/api/overview?src=10.0.0.9&top=1&recent=0"))
	if ov.Totals.Alerts != 3 || len(ov.TopRules) != 1 || len(ov.Recent) != 0 {
		t.Fatalf("filtered %+v", ov.Totals)
	}
	// window is relative to the newest event (22:16:00), not the clock.
	ov = decode[Overview](t, get(t, h, "/api/overview?window=30s"))
	if ov.Totals.Alerts != 1 || !ov.From.Equal(time.Date(2023, 11, 14, 22, 15, 30, 0, time.UTC)) {
		t.Fatalf("window: %d alerts from %v", ov.Totals.Alerts, ov.From)
	}
}

func TestAPIAlertsAndStats(t *testing.T) {
	_, h := testServer(t)
	res := decode[struct {
		Alerts []Alert `json:"alerts"`
		Total  int     `json:"total"`
	}](t, get(t, h, "/api/alerts?sid=4242"))
	if res.Total != 1 || res.Alerts[0].Payload != "</script><script>alert(1)</script>" {
		t.Fatalf("%+v", res)
	}
	st := decode[StatsSeries](t, get(t, h, "/api/stats?points=5"))
	if st.Total != 24 || len(st.Series) > 6 || st.Latest == nil {
		t.Fatalf("stats total %d, %d points", st.Total, len(st.Series))
	}
	status := decode[map[string]any](t, get(t, h, "/api/status"))
	if status["ingest"] == nil {
		t.Fatalf("%v", status)
	}
}

// Markup in log data reaches the browser only as escaped JSON.
func TestAPIEscapesMarkup(t *testing.T) {
	_, h := testServer(t)
	body := get(t, h, "/api/alerts?sid=4242").Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<img") ||
		!strings.Contains(body, `\`+`u003cscript`+`\`+`u003e`) {
		t.Fatalf("body %s", body)
	}
}

func TestAPIBadParams(t *testing.T) {
	_, h := testServer(t)
	for _, q := range []string{
		"/api/overview?from=yesterday", "/api/overview?sid=abc", "/api/overview?sid=-1",
		"/api/overview?top=0", "/api/overview?top=101", "/api/overview?source=evil",
		"/api/overview?window=-5m", "/api/overview?window=forever",
		"/api/overview?window=1h&from=2023-11-14T22:00:00Z",
		"/api/alerts?limit=0", "/api/alerts?limit=100000", "/api/alerts?offset=-1",
		"/api/stats?points=1", "/api/stats?to=x",
	} {
		rr := get(t, h, q)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, rr.Code)
			continue
		}
		var e map[string]string
		if json.Unmarshal(rr.Body.Bytes(), &e) != nil || e["error"] == "" {
			t.Errorf("%s: body %s", q, rr.Body.String())
		}
	}
}

func TestSecurityHeadersAndGuards(t *testing.T) {
	_, h := testServer(t)
	for _, path := range []string{"/", "/app.js", "/api/overview"} {
		rr := get(t, h, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rr.Code)
		}
		hd := rr.Header()
		if !strings.Contains(hd.Get("Content-Security-Policy"), "script-src 'self'") ||
			hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: headers %v", path, hd)
		}
	}
	if rr := get(t, h, "/"); !strings.Contains(rr.Body.String(), "SimpleIDS") {
		t.Fatal("index.html not served")
	}
	// DNS rebinding: a loopback dashboard refuses foreign Host headers.
	for host, want := range map[string]int{
		"localhost:8080": 200, "[::1]:8080": 200, "IDS.lan": 200, "evil.example:8080": 421, "": 421,
	} {
		rr := get(t, h, "/api/status", func(r *http.Request) { r.Host = host })
		if rr.Code != want {
			t.Errorf("Host %q: %d, want %d", host, rr.Code, want)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(m, "/api/overview", strings.NewReader("{}"))
		req.Host = "localhost"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", m, rr.Code)
		}
	}
}

func TestAllowedHosts(t *testing.T) {
	if allowedHosts(&net.TCPAddr{IP: net.IPv4(0, 0, 0, 0)}, "") != nil {
		t.Fatal("a non-loopback listener should accept any Host")
	}
	if h := allowedHosts(&net.TCPAddr{IP: net.IPv6loopback}, " A.example , "); !h["a.example"] || !h["::1"] {
		t.Fatalf("%v", h)
	}
}

// End to end over a real listener, as the binary runs.
func TestServeHTTP(t *testing.T) {
	_, h := testServer(t)
	ts := httptest.NewServer(h)
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/overview?recent=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"totals"`) {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}
