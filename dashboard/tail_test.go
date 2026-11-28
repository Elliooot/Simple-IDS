package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newFollower(t *testing.T, path string) (*Follower, *Store) {
	s := NewStore(1000, 100)
	fl := &Follower{Path: path, Follow: true, Store: s}
	fl.init()
	return fl, s
}

func appendFile(t *testing.T, path string, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func alerts(s *Store) int { return int(s.Overview(Filter{}, 1, 0).Ingest.Alerts) }

func line(sid int) string { return string(alertLine(t0, "1.1.1.1", sid, 1, "signature")) + "\n" }

func poll(t *testing.T, fl *Follower) {
	t.Helper()
	if err := fl.Poll(); err != nil {
		t.Fatal(err)
	}
}

func TestFollowPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.log")
	appendFile(t, path, line(1))
	fl, s := newFollower(t, path)
	poll(t, fl)
	l2 := line(2)
	appendFile(t, path, l2[:40]) // a write caught half way
	poll(t, fl)
	if alerts(s) != 1 {
		t.Fatalf("%d alerts after partial line", alerts(s))
	}
	appendFile(t, path, l2[40:])
	poll(t, fl)
	if n := alerts(s); n != 2 || s.Overview(Filter{}, 1, 0).Ingest.Invalid != 0 {
		t.Fatalf("%d alerts, ingest %+v", n, s.Overview(Filter{}, 1, 0).Ingest)
	}
}

// SimpleIDS's own rotation: ids.log is renamed to ids.log.1 and a new
// ids.log is opened. Lines written to the old file before the rename
// must not be lost.
func TestFollowRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ids.log")
	appendFile(t, path, line(1))
	fl, s := newFollower(t, path)
	poll(t, fl)
	appendFile(t, path, line(2)) // not yet read when the rotation happens
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	poll(t, fl) // old file drained; the new one does not exist yet
	if alerts(s) != 2 {
		t.Fatalf("%d alerts before the new file", alerts(s))
	}
	appendFile(t, path, line(3)+line(4))
	poll(t, fl)
	st := fl.Status()
	if alerts(s) != 4 || st.Reopened != 1 || len(st.Files) != 2 || !st.Files[0].Done {
		t.Fatalf("%d alerts, status %+v", alerts(s), st)
	}
	// Removed and recreated (e.g. logrotate without copytruncate).
	os.Remove(path)
	appendFile(t, path, line(5))
	poll(t, fl)
	if alerts(s) != 5 {
		t.Fatalf("%d alerts after recreate", alerts(s))
	}
}

func TestFollowTruncate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.log")
	appendFile(t, path, line(1)+line(2))
	fl, s := newFollower(t, path)
	poll(t, fl)
	if err := os.Truncate(path, 0); err != nil { // copytruncate
		t.Fatal(err)
	}
	appendFile(t, path, line(3))
	poll(t, fl)
	if alerts(s) != 3 || fl.Status().Reopened != 1 {
		t.Fatalf("%d alerts, status %+v", alerts(s), fl.Status())
	}
}

func TestReadRotatedFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.log")
	appendFile(t, path+".2", line(1))
	appendFile(t, path+".1", line(2)+strings.TrimSuffix(line(3), "\n")) // no final newline
	appendFile(t, path, line(4))
	s := NewStore(100, 10)
	fl := &Follower{Path: path, Rotated: true, Follow: false, Store: s}
	fl.Run(nil)
	rows, total := s.Alerts(Filter{}, 0, 10)
	if total != 4 {
		t.Fatalf("%d alerts", total)
	}
	for i, want := range []int{4, 3, 2, 1} { // newest (last read) first
		if rows[i].SID != want {
			t.Fatalf("order: %d at %d, want %d", rows[i].SID, i, want)
		}
	}
	files := fl.Status().Files
	if len(files) != 3 || files[0].Path != path+".2" || files[2].Path != path || !files[2].Done {
		t.Fatalf("files %+v", files)
	}
}

func TestSplitterLongLines(t *testing.T) {
	var got []string
	tooLong := 0
	ls := lineSplitter{emit: func(b []byte) { got = append(got, string(b)) }, tooLong: func() { tooLong++ }}
	big := strings.Repeat("x", maxLineBytes+1)
	// Long line split across writes, then a normal line, CRLF, blanks.
	ls.write([]byte("a\n" + big[:1000]))
	ls.write([]byte(big[1000:]))
	ls.write([]byte("tail-of-long\nb\r\n\n  \nc"))
	ls.write([]byte("\n"))
	if strings.Join(got, ",") != "a,b,c" || tooLong != 1 {
		t.Fatalf("got %q, %d too long", got, tooLong)
	}
	// Exactly maxLineBytes is fine.
	got = nil
	ls.write([]byte(big[:maxLineBytes] + "\n"))
	if len(got) != 1 || tooLong != 1 {
		t.Fatalf("max-size line: %d lines, %d too long", len(got), tooLong)
	}
}

func TestRunFollowStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.log")
	appendFile(t, path, line(1))
	s := NewStore(10, 10)
	fl := &Follower{Path: path, Follow: true, Interval: 5 * time.Millisecond, Store: s}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { fl.Run(stop); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for alerts(s) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	appendFile(t, path, line(2))
	for alerts(s) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	<-done
	if alerts(s) != 2 {
		t.Fatalf("%d alerts", alerts(s))
	}
}
