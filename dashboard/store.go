package main

// In-memory, bounded event store and the aggregations behind the API.
//
// Alerts and stats live in fixed-capacity rings: once full, the oldest
// events are dropped (and counted), so memory stays bounded however long
// the dashboard follows a log. Every query is a linear scan over the
// ring; at the default 200,000 alerts that takes a few milliseconds.

import (
	"sort"
	"sync"
	"time"
)

type ring[T any] struct {
	buf  []T
	head int // index of the oldest element
	n    int
}

func newRing[T any](capacity int) *ring[T] {
	if capacity < 1 {
		capacity = 1
	}
	return &ring[T]{buf: make([]T, capacity)}
}

// push appends v and reports whether the oldest element was overwritten.
func (r *ring[T]) push(v T) bool {
	if r.n < len(r.buf) {
		r.buf[(r.head+r.n)%len(r.buf)] = v
		r.n++
		return false
	}
	r.buf[r.head] = v
	r.head = (r.head + 1) % len(r.buf)
	return true
}

func (r *ring[T]) len() int { return r.n }

// at returns the i-th oldest element.
func (r *ring[T]) at(i int) *T { return &r.buf[(r.head+i)%len(r.buf)] }

// IngestStats describes what the reader has seen so far.
type IngestStats struct {
	Lines         uint64 `json:"lines"`
	Alerts        uint64 `json:"alerts"`
	Stats         uint64 `json:"stats"`
	OtherEvents   uint64 `json:"other_events"`
	Invalid       uint64 `json:"invalid"`
	TooLong       uint64 `json:"too_long"`
	DroppedAlerts uint64 `json:"dropped_alerts"`
	DroppedStats  uint64 `json:"dropped_stats"`
	Retained      int    `json:"retained_alerts"`
	Capacity      int    `json:"alert_capacity"`
}

type Store struct {
	mu     sync.RWMutex
	alerts *ring[Alert]
	stats  *ring[Stats]
	ingest IngestStats
	first  time.Time // earliest / latest event time seen (alerts and stats)
	last   time.Time
}

func NewStore(maxAlerts, maxStats int) *Store {
	return &Store{alerts: newRing[Alert](maxAlerts), stats: newRing[Stats](maxStats)}
}

func (s *Store) seenTime(t time.Time) {
	if s.first.IsZero() || t.Before(s.first) {
		s.first = t
	}
	if t.After(s.last) {
		s.last = t
	}
}

// AddLine parses one log line and stores the event it holds.
func (s *Store) AddLine(line []byte) {
	ev, err := ParseLine(line)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ingest.Lines++
	switch {
	case err == errTooLong:
		s.ingest.TooLong++
	case err != nil:
		s.ingest.Invalid++
	case ev.Alert != nil:
		s.ingest.Alerts++
		s.seenTime(ev.Alert.Time)
		if s.alerts.push(*ev.Alert) {
			s.ingest.DroppedAlerts++
		}
	case ev.Stats != nil:
		s.ingest.Stats++
		s.seenTime(ev.Stats.Time)
		if s.stats.push(*ev.Stats) {
			s.ingest.DroppedStats++
		}
	default:
		s.ingest.OtherEvents++
	}
}

// Last returns the time of the newest event seen (zero if none).
func (s *Store) Last() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.last
}

// CountTooLong records a line the reader skipped without parsing.
func (s *Store) CountTooLong() {
	s.mu.Lock()
	s.ingest.Lines++
	s.ingest.TooLong++
	s.mu.Unlock()
}

// Filter selects alerts. Zero values match everything; From/To are
// inclusive.
type Filter struct {
	From, To time.Time
	SrcIP    string
	DestIP   string
	SID      int // 0: any
	Source   string
	Priority int // 0: any
}

func (f *Filter) match(a *Alert) bool {
	if !f.From.IsZero() && a.Time.Before(f.From) {
		return false
	}
	if !f.To.IsZero() && a.Time.After(f.To) {
		return false
	}
	return (f.SrcIP == "" || a.SrcIP == f.SrcIP) &&
		(f.DestIP == "" || a.DestIP == f.DestIP) &&
		(f.SID == 0 || a.SID == f.SID) &&
		(f.Source == "" || a.Source == f.Source) &&
		(f.Priority == 0 || priorityClass(a.Priority) == priorityClass(f.Priority))
}

// priorityClass maps a priority to the timeline series 1, 2, 3, 4 (4+,
// and 0 which no shipped rule uses).
func priorityClass(p int) int {
	if p >= 1 && p <= 3 {
		return p
	}
	return 4
}

type Bucket struct {
	Time   time.Time `json:"t"`
	Counts [4]int    `json:"counts"` // priority 1, 2, 3, 4+
}

type SourceRow struct {
	IP    string    `json:"ip"`
	Count int       `json:"count"`
	Rules int       `json:"rules"` // distinct sids
	Last  time.Time `json:"last"`
}

type RuleRow struct {
	SID      int       `json:"sid"`
	Msg      string    `json:"msg"`
	Priority int       `json:"priority"`
	Source   string    `json:"source"`
	Category string    `json:"category,omitempty"`
	Count    int       `json:"count"`
	Sources  int       `json:"sources"` // distinct source IPs
	Last     time.Time `json:"last"`
}

type PortRow struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Count int    `json:"count"`
}

type Totals struct {
	Alerts     int    `json:"alerts"`
	Signature  int    `json:"signature"`
	Anomaly    int    `json:"anomaly"`
	Sources    int    `json:"sources"`
	Rules      int    `json:"rules"`
	ByPriority [4]int `json:"by_priority"`
}

type Overview struct {
	First         *time.Time  `json:"first"` // extent of all data, unfiltered
	Last          *time.Time  `json:"last"`
	From          *time.Time  `json:"from"` // the window this overview covers
	To            *time.Time  `json:"to"`
	BucketSeconds int64       `json:"bucket_seconds"`
	Totals        Totals      `json:"totals"`
	Timeline      []Bucket    `json:"timeline"`
	TopSources    []SourceRow `json:"top_sources"`
	TopRules      []RuleRow   `json:"top_rules"`
	TopPorts      []PortRow   `json:"top_ports"`
	Recent        []Alert     `json:"recent"`
	Ingest        IngestStats `json:"ingest"`
}

var bucketSizes = []time.Duration{
	time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 15 * time.Second,
	30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute,
	15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 3 * time.Hour,
	6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour,
}

const maxBuckets = 120

// pickBucket returns the smallest "nice" bucket giving at most maxBuckets
// buckets over span.
func pickBucket(span time.Duration) time.Duration {
	for _, b := range bucketSizes {
		if span/b < maxBuckets {
			return b
		}
	}
	b := bucketSizes[len(bucketSizes)-1]
	for span/b >= maxBuckets {
		b *= 2
	}
	return b
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *Store) snapshotIngest() IngestStats {
	in := s.ingest
	in.Retained = s.alerts.len()
	in.Capacity = len(s.alerts.buf)
	return in
}

// Overview aggregates the alerts that match f. With no From/To, the
// window is the whole extent of the data.
func (s *Store) Overview(f Filter, top, recent int) Overview {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ov := Overview{First: timePtr(s.first), Last: timePtr(s.last), Ingest: s.snapshotIngest()}
	from, to := f.From, f.To
	if from.IsZero() {
		from = s.first
	}
	if to.IsZero() {
		to = s.last
	}
	if from.IsZero() || to.Before(from) {
		ov.Timeline, ov.TopSources, ov.TopRules, ov.TopPorts, ov.Recent =
			[]Bucket{}, []SourceRow{}, []RuleRow{}, []PortRow{}, []Alert{}
		return ov
	}
	ov.From, ov.To = timePtr(from), timePtr(to)
	bucket := pickBucket(to.Sub(from))
	ov.BucketSeconds = int64(bucket / time.Second)
	start := from.Truncate(bucket)
	ov.Timeline = make([]Bucket, int(to.Sub(start)/bucket)+1)
	for i := range ov.Timeline {
		ov.Timeline[i].Time = start.Add(time.Duration(i) * bucket)
	}

	type srcAgg struct {
		row  SourceRow
		sids map[int]struct{}
	}
	type ruleAgg struct {
		row  RuleRow
		srcs map[string]struct{}
	}
	srcs := map[string]*srcAgg{}
	rules := map[int]*ruleAgg{}
	ports := map[PortRow]int{}

	for i := s.alerts.len() - 1; i >= 0; i-- { // newest first, for Recent
		a := s.alerts.at(i)
		if !f.match(a) || a.Time.Before(from) || a.Time.After(to) {
			continue
		}
		t := &ov.Totals
		t.Alerts++
		if a.Source == "anomaly" {
			t.Anomaly++
		} else {
			t.Signature++
		}
		pc := priorityClass(a.Priority)
		t.ByPriority[pc-1]++
		ov.Timeline[int(a.Time.Sub(start)/bucket)].Counts[pc-1]++

		sa := srcs[a.SrcIP]
		if sa == nil {
			sa = &srcAgg{row: SourceRow{IP: a.SrcIP}, sids: map[int]struct{}{}}
			srcs[a.SrcIP] = sa
		}
		sa.row.Count++
		sa.sids[a.SID] = struct{}{}
		if a.Time.After(sa.row.Last) {
			sa.row.Last = a.Time
		}

		ra := rules[a.SID]
		if ra == nil {
			ra = &ruleAgg{row: RuleRow{SID: a.SID, Msg: a.Msg, Priority: a.Priority,
				Source: a.Source, Category: a.Category}, srcs: map[string]struct{}{}}
			rules[a.SID] = ra
		}
		ra.row.Count++
		ra.srcs[a.SrcIP] = struct{}{}
		if a.Time.After(ra.row.Last) {
			ra.row.Last = a.Time
		}

		ports[PortRow{Port: a.DestPort, Proto: a.Proto}]++
		if len(ov.Recent) < recent {
			ov.Recent = append(ov.Recent, *a)
		}
	}
	ov.Totals.Sources = len(srcs)
	ov.Totals.Rules = len(rules)

	ov.TopSources = make([]SourceRow, 0, len(srcs))
	for _, sa := range srcs {
		sa.row.Rules = len(sa.sids)
		ov.TopSources = append(ov.TopSources, sa.row)
	}
	sort.Slice(ov.TopSources, func(i, j int) bool {
		a, b := ov.TopSources[i], ov.TopSources[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.IP < b.IP
	})
	ov.TopRules = make([]RuleRow, 0, len(rules))
	for _, ra := range rules {
		ra.row.Sources = len(ra.srcs)
		ov.TopRules = append(ov.TopRules, ra.row)
	}
	sort.Slice(ov.TopRules, func(i, j int) bool {
		a, b := ov.TopRules[i], ov.TopRules[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.SID < b.SID
	})
	ov.TopPorts = make([]PortRow, 0, len(ports))
	for p, n := range ports {
		p.Count = n
		ov.TopPorts = append(ov.TopPorts, p)
	}
	sort.Slice(ov.TopPorts, func(i, j int) bool {
		a, b := ov.TopPorts[i], ov.TopPorts[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Proto < b.Proto
	})
	if len(ov.TopSources) > top {
		ov.TopSources = ov.TopSources[:top]
	}
	if len(ov.TopRules) > top {
		ov.TopRules = ov.TopRules[:top]
	}
	if len(ov.TopPorts) > top {
		ov.TopPorts = ov.TopPorts[:top]
	}
	if ov.Recent == nil {
		ov.Recent = []Alert{}
	}
	return ov
}

// Alerts returns matching alerts, newest first, skipping offset.
func (s *Store) Alerts(f Filter, offset, limit int) (rows []Alert, total int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows = []Alert{}
	for i := s.alerts.len() - 1; i >= 0; i-- {
		a := s.alerts.at(i)
		if !f.match(a) {
			continue
		}
		if total >= offset && len(rows) < limit {
			rows = append(rows, *a)
		}
		total++
	}
	return rows, total
}

type StatsSeries struct {
	Series []Stats `json:"series"`
	Latest *Stats  `json:"latest"`
	Total  int     `json:"total"` // points in the window before downsampling
}

// StatsSeries returns stats points in [from, to], downsampled to at
// most maxPoints by keeping evenly spaced points (and always the last).
func (s *Store) StatsSeries(from, to time.Time, maxPoints int) StatsSeries {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := StatsSeries{Series: []Stats{}}
	if n := s.stats.len(); n > 0 {
		latest := *s.stats.at(n - 1)
		out.Latest = &latest
	}
	var in []int
	for i := 0; i < s.stats.len(); i++ {
		st := s.stats.at(i)
		if (!from.IsZero() && st.Time.Before(from)) || (!to.IsZero() && st.Time.After(to)) {
			continue
		}
		in = append(in, i)
	}
	out.Total = len(in)
	if maxPoints < 2 {
		maxPoints = 2
	}
	stride := 1
	if len(in) > maxPoints {
		stride = (len(in) + maxPoints - 2) / (maxPoints - 1)
	}
	for k := 0; k < len(in); k += stride {
		out.Series = append(out.Series, *s.stats.at(in[k]))
	}
	if len(in) > 0 && (len(in)-1)%stride != 0 {
		out.Series = append(out.Series, *s.stats.at(in[len(in)-1]))
	}
	sort.SliceStable(out.Series, func(i, j int) bool {
		return out.Series[i].Time.Before(out.Series[j].Time)
	})
	return out
}
