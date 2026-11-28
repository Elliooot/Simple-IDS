package main

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/sample.log is real SimpleIDS output (see README.md); the
// schema check (make schema) validates it against docs/eve-schema.json.
func readFixture(t testing.TB) [][]byte {
	t.Helper()
	data, err := os.ReadFile("testdata/sample.log")
	if err != nil {
		t.Fatal(err)
	}
	var lines [][]byte
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, maxLineBytes)
	for sc.Scan() {
		lines = append(lines, append([]byte(nil), sc.Bytes()...))
	}
	return lines
}

func TestParseFixture(t *testing.T) {
	var alerts, stats int
	for i, line := range readFixture(t) {
		ev, err := ParseLine(line)
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		switch {
		case ev.Alert != nil:
			alerts++
			a := ev.Alert
			if a.Time.IsZero() || a.SrcIP == "" || a.SID == 0 || a.Msg == "" {
				t.Fatalf("line %d: incomplete alert %+v", i+1, a)
			}
		case ev.Stats != nil:
			stats++
		default:
			t.Fatalf("line %d: unexpected event %q", i+1, ev.Type)
		}
	}
	if alerts != 226 || stats != 24 {
		t.Fatalf("got %d alerts, %d stats; want 226, 24", alerts, stats)
	}
}

func TestParseAlertFields(t *testing.T) {
	line := `{"timestamp":"2023-11-14T22:13:20.123456Z","flow_id":7,"event_type":"alert",` +
		`"src_ip":"2001:db8::2","src_port":56000,"dest_ip":"2001:db8::1","dest_port":80,` +
		`"proto":"TCP","app_proto":"http","alert":{"action":"alert","sid":941001,"rev":1,` +
		`"priority":1,"category":"web-application-attack","source":"signature","msg":"XSS"},` +
		`"payload":"/?x=<script>ÿ","payload_truncated":true}`
	ev, err := ParseLine([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	a := ev.Alert
	want := Alert{
		Time: time.Date(2023, 11, 14, 22, 13, 20, 123456000, time.UTC), FlowID: 7,
		SrcIP: "2001:db8::2", SrcPort: 56000, DestIP: "2001:db8::1", DestPort: 80,
		Proto: "TCP", AppProto: "http", Action: "alert", SID: 941001, Rev: 1, Priority: 1,
		Category: "web-application-attack", Source: "signature", Msg: "XSS",
		Payload: "/?x=<script>ÿ", Truncated: true,
	}
	if *a != want {
		t.Fatalf("got %+v\nwant %+v", *a, want)
	}
}

func TestParseStatsFields(t *testing.T) {
	line := `{"timestamp":"2023-11-14T22:13:41.000000Z","event_type":"stats","stats":{"uptime":21.0,` +
		`"capture":{"packets":22,"bytes":3474,"interval":1.0,"interval_packets":3,"pps":3.0,"mbps":0.01,` +
		`"kernel_received":22,"kernel_drops":2,"if_drops":0,"drop_rate":0.083333},` +
		`"flow":{"active":5,"evicted":1},"stream":{"memory_bytes":100,"memcap_bytes":200,"memcap_drops":0},` +
		`"detect":{"rules":300,"signature_alerts":43,"anomaly_alerts":3},"memory":{"rss_peak_bytes":30261248},` +
		`"latency_ns":{"p50":144,"p99":15400}}}`
	ev, err := ParseLine([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	s := ev.Stats
	if s.Packets != 22 || s.PPS != 3 || s.FlowsActive != 5 || s.RSSPeak != 30261248 || s.Rules != 300 ||
		s.DropRate == nil || *s.DropRate != 0.083333 || *s.KernelDrops != 2 ||
		s.LatencyP50 == nil || *s.LatencyP99 != 15400 {
		t.Fatalf("got %+v", s)
	}
	// Offline runs have neither kernel counters nor (by default) latency.
	ev, err = ParseLine([]byte(`{"timestamp":"2023-11-14T22:13:41.000000Z","event_type":"stats","stats":{}}`))
	if err != nil || ev.Stats.DropRate != nil || ev.Stats.LatencyP50 != nil {
		t.Fatalf("got %+v, %v", ev.Stats, err)
	}
}

func TestParseRejects(t *testing.T) {
	ts := `"timestamp":"2023-11-14T22:13:20.000000Z"`
	alert := `"src_ip":"1.2.3.4","dest_ip":"5.6.7.8","alert":{"sid":1}`
	cases := map[string]string{
		"not json":       `{"event_type":"alert"`,
		"no event_type":  `{` + ts + `}`,
		"array":          `[1,2]`,
		"bad timestamp":  `{"timestamp":"yesterday","event_type":"alert",` + alert + `}`,
		"no timestamp":   `{"event_type":"alert",` + alert + `}`,
		"no alert":       `{` + ts + `,"event_type":"alert","src_ip":"1.2.3.4","dest_ip":"5.6.7.8"}`,
		"no sid":         `{` + ts + `,"event_type":"alert","src_ip":"1.2.3.4","dest_ip":"5.6.7.8","alert":{}}`,
		"no src_ip":      `{` + ts + `,"event_type":"alert","dest_ip":"5.6.7.8","alert":{"sid":1}}`,
		"sid as string":  `{` + ts + `,"event_type":"alert",` + strings.Replace(alert, `"sid":1`, `"sid":"1"`, 1) + `}`,
		"stats no body":  `{` + ts + `,"event_type":"stats"}`,
		"stats as array": `{` + ts + `,"event_type":"stats","stats":[]}`,
		"type not str":   `{` + ts + `,"event_type":5}`,
		"before 1970":    `{"timestamp":"0001-01-01T00:00:00Z","event_type":"alert",` + alert + `}`,
	}
	for name, line := range cases {
		if ev, err := ParseLine([]byte(line)); err == nil {
			t.Errorf("%s: accepted, got %+v", name, ev)
		}
	}
	long := `{"event_type":"alert","payload":"` + strings.Repeat("A", maxLineBytes) + `"}`
	if _, err := ParseLine([]byte(long)); err != errTooLong {
		t.Errorf("long line: got %v", err)
	}
}

func TestParseUnknownEventType(t *testing.T) {
	ev, err := ParseLine([]byte(`{"event_type":"flow","timestamp":"x"}`))
	if err != nil || ev.Alert != nil || ev.Stats != nil || ev.Type != "flow" {
		t.Fatalf("got %+v, %v", ev, err)
	}
}

func TestParseClipsStrings(t *testing.T) {
	line := `{"timestamp":"2023-11-14T22:13:20.000000Z","event_type":"alert","src_ip":"1.2.3.4",` +
		`"dest_ip":"5.6.7.8","alert":{"sid":1,"msg":"` + strings.Repeat("m", 3*maxStringBytes) + `"},` +
		`"payload":"` + strings.Repeat("p", 3*maxStringBytes) + `"}`
	ev, err := ParseLine([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Alert.Msg) != maxStringBytes || len(ev.Alert.Payload) != maxStringBytes {
		t.Fatalf("msg %d, payload %d bytes", len(ev.Alert.Msg), len(ev.Alert.Payload))
	}
}

// The log is attacker-influenced input: parsing must never panic, and
// whatever is accepted must be storable and aggregatable.
func FuzzParseLine(f *testing.F) {
	for _, line := range readFixture(f) {
		f.Add(line)
	}
	f.Add([]byte(`{"event_type":"stats","timestamp":"2023-11-14T22:13:20Z","stats":{"capture":{"drop_rate":1e308}}}`))
	f.Add([]byte(`{"event_type":"alert","timestamp":"0001-01-01T00:00:00Z","src_ip":"","dest_ip":"","alert":{"sid":-1,"priority":-5}}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		ev, err := ParseLine(line)
		if err != nil {
			return
		}
		s := NewStore(4, 4)
		s.AddLine(line)
		s.AddLine(line)
		ov := s.Overview(Filter{}, 3, 3)
		if ev.Alert != nil && ov.Totals.Alerts != 2 {
			t.Fatalf("alert stored %d times", ov.Totals.Alerts)
		}
		if len(ov.Timeline) > maxBuckets+2 {
			t.Fatalf("%d buckets", len(ov.Timeline))
		}
		s.Alerts(Filter{}, 0, 10)
		s.StatsSeries(time.Time{}, time.Time{}, 10)
	})
}
