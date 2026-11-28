package main

import (
	"fmt"
	"sort"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func alertLine(at time.Time, src string, sid, prio int, source string) []byte {
	return []byte(fmt.Sprintf(`{"timestamp":%q,"flow_id":1,"event_type":"alert","src_ip":%q,`+
		`"src_port":1234,"dest_ip":"10.0.0.1","dest_port":80,"proto":"TCP","alert":{"action":"alert",`+
		`"sid":%d,"rev":0,"priority":%d,"source":%q,"msg":"rule %d"},"payload":"x","payload_truncated":false}`,
		at.Format(time.RFC3339Nano), src, sid, prio, source, sid))
}

func statsLine(at time.Time, packets int) []byte {
	return []byte(fmt.Sprintf(`{"timestamp":%q,"event_type":"stats","stats":{"capture":{"packets":%d,`+
		`"interval":1,"pps":%d}}}`, at.Format(time.RFC3339Nano), packets, packets))
}

func fixtureStore(t *testing.T) *Store {
	s := NewStore(1000, 100)
	for _, l := range readFixture(t) {
		s.AddLine(l)
	}
	return s
}

func TestRing(t *testing.T) {
	r := newRing[int](3)
	for i := 1; i <= 5; i++ {
		dropped := r.push(i)
		if dropped != (i > 3) {
			t.Fatalf("push %d: dropped=%v", i, dropped)
		}
	}
	if r.len() != 3 || *r.at(0) != 3 || *r.at(2) != 5 {
		t.Fatalf("ring holds %v (head %d)", r.buf, r.head)
	}
}

func TestStoreBounded(t *testing.T) {
	s := NewStore(10, 5)
	for i := 0; i < 25; i++ {
		s.AddLine(alertLine(t0.Add(time.Duration(i)*time.Second), "1.1.1.1", 1000+i, 1, "signature"))
		s.AddLine(statsLine(t0.Add(time.Duration(i)*time.Second), i))
	}
	s.AddLine([]byte("garbage"))
	s.AddLine([]byte(`{"event_type":"flow"}`))
	ov := s.Overview(Filter{}, 100, 100)
	in := ov.Ingest
	if in.Lines != 52 || in.Alerts != 25 || in.Stats != 25 || in.Invalid != 1 || in.OtherEvents != 1 ||
		in.DroppedAlerts != 15 || in.DroppedStats != 20 || in.Retained != 10 {
		t.Fatalf("ingest %+v", in)
	}
	// The newest ten survive; the extent still covers everything seen.
	if ov.Totals.Alerts != 10 || ov.Recent[0].SID != 1024 || ov.Recent[9].SID != 1015 {
		t.Fatalf("totals %+v, recent %d..%d", ov.Totals, ov.Recent[0].SID, ov.Recent[9].SID)
	}
	if !ov.First.Equal(t0) || !ov.Last.Equal(t0.Add(24*time.Second)) {
		t.Fatalf("extent %v .. %v", ov.First, ov.Last)
	}
	if st := s.StatsSeries(time.Time{}, time.Time{}, 100); len(st.Series) != 5 || st.Latest.Packets != 24 {
		t.Fatalf("stats %+v", st)
	}
}

// Overview against an independent count over the fixture.
func TestOverviewFixture(t *testing.T) {
	s := fixtureStore(t)
	var want struct {
		total, sig, anom int
		prio             [4]int
		src              map[string]int
		sid              map[int]int
	}
	want.src, want.sid = map[string]int{}, map[int]int{}
	for _, l := range readFixture(t) {
		ev, _ := ParseLine(l)
		if a := ev.Alert; a != nil {
			want.total++
			if a.Source == "anomaly" {
				want.anom++
			} else {
				want.sig++
			}
			want.prio[priorityClass(a.Priority)-1]++
			want.src[a.SrcIP]++
			want.sid[a.SID]++
		}
	}
	ov := s.Overview(Filter{}, 1000, 0)
	tt := ov.Totals
	if tt.Alerts != want.total || tt.Signature != want.sig || tt.Anomaly != want.anom ||
		tt.ByPriority != want.prio || tt.Sources != len(want.src) || tt.Rules != len(want.sid) {
		t.Fatalf("totals %+v, want %+v", tt, want)
	}
	sum := 0
	for _, b := range ov.Timeline {
		for _, c := range b.Counts {
			sum += c
		}
	}
	if sum != want.total || len(ov.Timeline) > maxBuckets+1 {
		t.Fatalf("timeline holds %d alerts in %d buckets", sum, len(ov.Timeline))
	}
	for _, r := range ov.TopRules {
		if want.sid[r.SID] != r.Count {
			t.Fatalf("sid %d: %d, want %d", r.SID, r.Count, want.sid[r.SID])
		}
	}
	if !sort.SliceIsSorted(ov.TopRules, func(i, j int) bool { return ov.TopRules[i].Count > ov.TopRules[j].Count }) {
		t.Fatal("top rules not sorted")
	}
	if ov.TopSources[0].IP != "10.0.0.2" || ov.TopSources[0].Count != want.src["10.0.0.2"] {
		t.Fatalf("top source %+v", ov.TopSources[0])
	}
}

func TestOverviewFilters(t *testing.T) {
	s := NewStore(100, 10)
	s.AddLine(alertLine(t0, "1.1.1.1", 1001, 1, "signature"))
	s.AddLine(alertLine(t0.Add(time.Minute), "1.1.1.1", 1002, 2, "signature"))
	s.AddLine(alertLine(t0.Add(2*time.Minute), "2.2.2.2", 900001, 2, "anomaly"))
	s.AddLine(alertLine(t0.Add(3*time.Minute), "2.2.2.2", 1001, 5, "signature"))
	cases := []struct {
		f    Filter
		want int
	}{
		{Filter{}, 4},
		{Filter{SrcIP: "1.1.1.1"}, 2},
		{Filter{SID: 1001}, 2},
		{Filter{Source: "anomaly"}, 1},
		{Filter{Priority: 2}, 2},
		{Filter{Priority: 4}, 1}, // P4+ includes priority 5
		{Filter{From: t0.Add(time.Minute)}, 3},
		{Filter{To: t0.Add(time.Minute)}, 2},
		{Filter{From: t0.Add(time.Minute), To: t0.Add(2 * time.Minute)}, 2},
		{Filter{SrcIP: "2.2.2.2", SID: 1001}, 1},
		{Filter{DestIP: "10.0.0.9"}, 0},
	}
	for _, c := range cases {
		if got := s.Overview(c.f, 10, 10).Totals.Alerts; got != c.want {
			t.Errorf("%+v: %d alerts, want %d", c.f, got, c.want)
		}
		if rows, total := s.Alerts(c.f, 0, 100); total != c.want || len(rows) != c.want {
			t.Errorf("%+v: Alerts %d/%d, want %d", c.f, len(rows), total, c.want)
		}
	}
	rows, total := s.Alerts(Filter{}, 1, 2)
	if total != 4 || len(rows) != 2 || rows[0].SID != 900001 || rows[1].SID != 1002 {
		t.Fatalf("page: %d %+v", total, rows)
	}
}

func TestTimelineBuckets(t *testing.T) {
	s := NewStore(10000, 10)
	for i := 0; i < 1000; i++ {
		s.AddLine(alertLine(t0.Add(time.Duration(i)*37*time.Second), "1.1.1.1", 1, 1+i%4, "signature"))
	}
	ov := s.Overview(Filter{}, 10, 0)
	if ov.BucketSeconds != 600 || len(ov.Timeline) > maxBuckets {
		t.Fatalf("bucket %ds, %d buckets", ov.BucketSeconds, len(ov.Timeline))
	}
	if !ov.Timeline[0].Time.Equal(t0) || ov.Totals.ByPriority != [4]int{250, 250, 250, 250} {
		t.Fatalf("first bucket %v, by priority %v", ov.Timeline[0].Time, ov.Totals.ByPriority)
	}
	// One instant: a single one-second bucket.
	one := NewStore(10, 10)
	one.AddLine(alertLine(t0, "1.1.1.1", 1, 1, "signature"))
	if ov := one.Overview(Filter{}, 10, 0); len(ov.Timeline) != 1 || ov.BucketSeconds != 1 {
		t.Fatalf("single: %d buckets of %ds", len(ov.Timeline), ov.BucketSeconds)
	}
	// Absurd windows stay bounded.
	ov = one.Overview(Filter{From: time.Unix(0, 0), To: time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)}, 10, 0)
	if len(ov.Timeline) > maxBuckets+1 || ov.Totals.Alerts != 1 {
		t.Fatalf("wide window: %d buckets, %d alerts", len(ov.Timeline), ov.Totals.Alerts)
	}
	// Empty store, and a window with nothing in it.
	if ov := NewStore(1, 1).Overview(Filter{}, 10, 10); ov.Totals.Alerts != 0 || ov.Timeline == nil {
		t.Fatalf("empty: %+v", ov)
	}
}

func TestPickBucket(t *testing.T) {
	for _, span := range []time.Duration{0, time.Second, time.Minute, time.Hour, 24 * time.Hour,
		365 * 24 * time.Hour, 100 * 365 * 24 * time.Hour} {
		b := pickBucket(span)
		if span/b >= maxBuckets {
			t.Errorf("span %v: bucket %v gives %d buckets", span, b, span/b)
		}
	}
}

func TestStatsDownsample(t *testing.T) {
	s := NewStore(1, 10000)
	for i := 0; i < 1000; i++ {
		s.AddLine(statsLine(t0.Add(time.Duration(i)*time.Second), i))
	}
	st := s.StatsSeries(time.Time{}, time.Time{}, 100)
	if st.Total != 1000 || len(st.Series) > 100 || st.Series[0].Packets != 0 ||
		st.Series[len(st.Series)-1].Packets != 999 {
		t.Fatalf("total %d, %d points, %d..%d", st.Total, len(st.Series), st.Series[0].Packets,
			st.Series[len(st.Series)-1].Packets)
	}
	st = s.StatsSeries(t0.Add(100*time.Second), t0.Add(109*time.Second), 100)
	if st.Total != 10 || len(st.Series) != 10 || st.Series[0].Packets != 100 {
		t.Fatalf("window: %+v", st)
	}
}
