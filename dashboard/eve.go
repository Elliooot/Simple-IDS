package main

// Parsing of SimpleIDS EVE JSON log lines (docs/eve-schema.json).
//
// Log lines are untrusted: the payload and, through it, everything an
// attacker sent end up here. Parsing never panics, rejects lines that
// lack the fields the dashboard relies on, and bounds string sizes so a
// hostile or corrupted log cannot blow up memory.

import (
	"encoding/json"
	"errors"
	"time"
)

const (
	maxLineBytes   = 64 << 10 // longer lines are skipped (SimpleIDS writes < 4 KiB)
	maxStringBytes = 4096     // msg, payload and the like are cut to this
)

// Alert is one event_type:"alert" line.
type Alert struct {
	Time      time.Time `json:"timestamp"`
	FlowID    uint64    `json:"flow_id"`
	SrcIP     string    `json:"src_ip"`
	SrcPort   int       `json:"src_port"`
	DestIP    string    `json:"dest_ip"`
	DestPort  int       `json:"dest_port"`
	Proto     string    `json:"proto"`
	AppProto  string    `json:"app_proto,omitempty"`
	Action    string    `json:"action"`
	SID       int       `json:"sid"`
	Rev       int       `json:"rev"`
	Priority  int       `json:"priority"`
	Category  string    `json:"category,omitempty"`
	Source    string    `json:"source"`
	Msg       string    `json:"msg"`
	Payload   string    `json:"payload"`
	Truncated bool      `json:"payload_truncated"`
}

// Stats is the subset of an event_type:"stats" line the charts use.
type Stats struct {
	Time          time.Time `json:"t"`
	Uptime        float64   `json:"uptime"`
	Packets       uint64    `json:"packets"`
	Bytes         uint64    `json:"bytes"`
	Interval      float64   `json:"interval"`
	PPS           float64   `json:"pps"`
	Mbps          float64   `json:"mbps"`
	DropRate      *float64  `json:"drop_rate,omitempty"` // live capture only
	KernelDrops   *uint64   `json:"kernel_drops,omitempty"`
	FlowsActive   uint64    `json:"flows_active"`
	FlowsEvicted  uint64    `json:"flows_evicted"`
	StreamBytes   uint64    `json:"stream_bytes"`
	StreamMemcap  uint64    `json:"stream_memcap"`
	MemcapDrops   uint64    `json:"memcap_drops"`
	RSSPeak       uint64    `json:"rss_peak_bytes"`
	Rules         int       `json:"rules"`
	SigAlerts     uint64    `json:"signature_alerts"`
	AnomalyAlerts uint64    `json:"anomaly_alerts"`
	HTTPRequests  uint64    `json:"http_requests"`
	TLSHellos     uint64    `json:"tls_hellos"`
	DNSQueries    uint64    `json:"dns_queries"`
	LatencyP50    *uint64   `json:"latency_p50_ns,omitempty"`
	LatencyP99    *uint64   `json:"latency_p99_ns,omitempty"`
}

// Event is the result of parsing one line: exactly one of Alert/Stats
// is set, or neither for an event type the dashboard does not know.
type Event struct {
	Type  string
	Alert *Alert
	Stats *Stats
}

var (
	errTooLong   = errors.New("line too long")
	errNoType    = errors.New("missing event_type")
	errTimestamp = errors.New("bad timestamp")
	errMissing   = errors.New("missing required field")
)

type rawAlert struct {
	Timestamp string  `json:"timestamp"`
	FlowID    uint64  `json:"flow_id"`
	SrcIP     *string `json:"src_ip"`
	SrcPort   int     `json:"src_port"`
	DestIP    *string `json:"dest_ip"`
	DestPort  int     `json:"dest_port"`
	Proto     string  `json:"proto"`
	AppProto  string  `json:"app_proto"`
	Alert     *struct {
		Action   string `json:"action"`
		SID      *int   `json:"sid"`
		Rev      int    `json:"rev"`
		Priority int    `json:"priority"`
		Category string `json:"category"`
		Source   string `json:"source"`
		Msg      string `json:"msg"`
	} `json:"alert"`
	Payload   string `json:"payload"`
	Truncated bool   `json:"payload_truncated"`
}

type rawStats struct {
	Timestamp string `json:"timestamp"`
	Stats     *struct {
		Uptime  float64 `json:"uptime"`
		Capture struct {
			Packets     uint64   `json:"packets"`
			Bytes       uint64   `json:"bytes"`
			Interval    float64  `json:"interval"`
			PPS         float64  `json:"pps"`
			Mbps        float64  `json:"mbps"`
			KernelDrops *uint64  `json:"kernel_drops"`
			DropRate    *float64 `json:"drop_rate"`
		} `json:"capture"`
		Flow struct {
			Active  uint64 `json:"active"`
			Evicted uint64 `json:"evicted"`
		} `json:"flow"`
		Stream struct {
			MemoryBytes uint64 `json:"memory_bytes"`
			Memcap      uint64 `json:"memcap_bytes"`
			MemcapDrops uint64 `json:"memcap_drops"`
		} `json:"stream"`
		App struct {
			HTTP uint64 `json:"http_requests"`
			TLS  uint64 `json:"tls_hellos"`
			DNS  uint64 `json:"dns_queries"`
		} `json:"app"`
		Detect struct {
			Rules     int    `json:"rules"`
			SigAlerts uint64 `json:"signature_alerts"`
			Anomaly   uint64 `json:"anomaly_alerts"`
		} `json:"detect"`
		Memory struct {
			RSSPeak uint64 `json:"rss_peak_bytes"`
		} `json:"memory"`
		Latency *struct {
			P50 uint64 `json:"p50"`
			P99 uint64 `json:"p99"`
		} `json:"latency_ns"`
	} `json:"stats"`
}

func clip(s string) string {
	if len(s) <= maxStringBytes {
		return s
	}
	return s[:maxStringBytes]
}

// parseTime accepts SimpleIDS's "2006-01-02T15:04:05.000000Z" and any
// other RFC 3339 time from 1970 on (the zero time means "no data").
func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 1970 { // pcap time starts at the epoch
		return time.Time{}, errTimestamp
	}
	return t.UTC(), nil
}

// ParseLine parses one log line (without the trailing newline).
func ParseLine(line []byte) (Event, error) {
	if len(line) > maxLineBytes {
		return Event{}, errTooLong
	}
	var head struct {
		EventType *string `json:"event_type"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return Event{}, err
	}
	if head.EventType == nil {
		return Event{}, errNoType
	}
	ev := Event{Type: clip(*head.EventType)}
	switch ev.Type {
	case "alert":
		a, err := parseAlert(line)
		if err != nil {
			return Event{}, err
		}
		ev.Alert = a
	case "stats":
		s, err := parseStats(line)
		if err != nil {
			return Event{}, err
		}
		ev.Stats = s
	}
	return ev, nil
}

func parseAlert(line []byte) (*Alert, error) {
	var r rawAlert
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	if r.Alert == nil || r.Alert.SID == nil || r.SrcIP == nil || r.DestIP == nil {
		return nil, errMissing
	}
	t, err := parseTime(r.Timestamp)
	if err != nil {
		return nil, err
	}
	return &Alert{
		Time: t, FlowID: r.FlowID,
		SrcIP: clip(*r.SrcIP), SrcPort: r.SrcPort,
		DestIP: clip(*r.DestIP), DestPort: r.DestPort,
		Proto: clip(r.Proto), AppProto: clip(r.AppProto),
		Action: clip(r.Alert.Action), SID: *r.Alert.SID, Rev: r.Alert.Rev,
		Priority: r.Alert.Priority, Category: clip(r.Alert.Category),
		Source: clip(r.Alert.Source), Msg: clip(r.Alert.Msg),
		Payload: clip(r.Payload), Truncated: r.Truncated,
	}, nil
}

func parseStats(line []byte) (*Stats, error) {
	var r rawStats
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	if r.Stats == nil {
		return nil, errMissing
	}
	t, err := parseTime(r.Timestamp)
	if err != nil {
		return nil, err
	}
	s := r.Stats
	out := &Stats{
		Time: t, Uptime: s.Uptime,
		Packets: s.Capture.Packets, Bytes: s.Capture.Bytes, Interval: s.Capture.Interval,
		PPS: s.Capture.PPS, Mbps: s.Capture.Mbps,
		DropRate: s.Capture.DropRate, KernelDrops: s.Capture.KernelDrops,
		FlowsActive: s.Flow.Active, FlowsEvicted: s.Flow.Evicted,
		StreamBytes: s.Stream.MemoryBytes, StreamMemcap: s.Stream.Memcap,
		MemcapDrops: s.Stream.MemcapDrops, RSSPeak: s.Memory.RSSPeak,
		Rules: s.Detect.Rules, SigAlerts: s.Detect.SigAlerts, AnomalyAlerts: s.Detect.Anomaly,
		HTTPRequests: s.App.HTTP, TLSHellos: s.App.TLS, DNSQueries: s.App.DNS,
	}
	if s.Latency != nil {
		p50, p99 := s.Latency.P50, s.Latency.P99
		out.LatencyP50, out.LatencyP99 = &p50, &p99
	}
	return out, nil
}
