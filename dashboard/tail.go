package main

// Reading the log: rotated files once at start, then following the live
// file across SimpleIDS's own rotation (ids.log -> ids.log.1), external
// logrotate (rename, or copytruncate) and SIGHUP reopen.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

// lineSplitter turns a byte stream into lines, bounding each line to
// maxLineBytes: the rest of an over-long line is discarded.
type lineSplitter struct {
	buf      []byte
	skipping bool // inside an over-long line, waiting for its newline
	emit     func([]byte)
	tooLong  func()
}

func (ls *lineSplitter) write(p []byte) {
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !ls.skipping {
			if len(ls.buf)+len(chunk) > maxLineBytes {
				ls.skipping = true
				ls.buf = ls.buf[:0]
				ls.tooLong()
			} else {
				ls.buf = append(ls.buf, chunk...)
			}
		}
		if i < 0 {
			return
		}
		if !ls.skipping {
			line := bytes.TrimSuffix(ls.buf, []byte{'\r'})
			if len(bytes.TrimSpace(line)) > 0 {
				ls.emit(line)
			}
		}
		ls.buf = ls.buf[:0]
		ls.skipping = false
		p = p[i+1:]
	}
}

// pending reports whether a partial line is buffered.
func (ls *lineSplitter) pending() bool { return len(ls.buf) > 0 || ls.skipping }

func (ls *lineSplitter) reset() {
	ls.buf = ls.buf[:0]
	ls.skipping = false
}

// FileState is what /api/status shows about each file read.
type FileState struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Done   bool   `json:"done"` // a rotated file, read completely
}

// Follower reads a log and, with Follow, keeps polling it for new lines.
type Follower struct {
	Path     string
	Rotated  bool // read Path.N ... Path.1 first
	Follow   bool
	Interval time.Duration
	Store    *Store

	mu       sync.Mutex
	files    []FileState
	reopened int
	lastErr  string

	f   *os.File
	off int64
	ls  lineSplitter
}

type FollowerStatus struct {
	Files    []FileState `json:"files"`
	Follow   bool        `json:"follow"`
	Reopened int         `json:"reopened"` // rotations / truncations noticed
	Error    string      `json:"error,omitempty"`
}

func (fl *Follower) Status() FollowerStatus {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	return FollowerStatus{Files: append([]FileState(nil), fl.files...), Follow: fl.Follow,
		Reopened: fl.reopened, Error: fl.lastErr}
}

func (fl *Follower) setErr(err error) {
	fl.mu.Lock()
	if err != nil {
		fl.lastErr = err.Error()
	} else {
		fl.lastErr = ""
	}
	fl.mu.Unlock()
}

func (fl *Follower) init() {
	fl.ls.emit = fl.Store.AddLine
	fl.ls.tooLong = fl.Store.CountTooLong
	if fl.Interval <= 0 {
		fl.Interval = time.Second
	}
}

// readRotated reads Path.N .. Path.1, oldest first.
func (fl *Follower) readRotated() {
	var names []string
	for i := 1; i <= 1000; i++ {
		name := fl.Path + "." + strconv.Itoa(i)
		if _, err := os.Stat(name); err != nil {
			break
		}
		names = append(names, name)
	}
	for i := len(names) - 1; i >= 0; i-- {
		f, err := os.Open(names[i])
		if err != nil {
			fl.setErr(err)
			continue
		}
		n, _ := io.Copy(writerFunc(fl.ls.write), bufio.NewReaderSize(f, 64<<10))
		f.Close()
		fl.flushPartial()
		fl.mu.Lock()
		fl.files = append(fl.files, FileState{Path: names[i], Offset: n, Done: true})
		fl.mu.Unlock()
	}
}

type writerFunc func([]byte)

func (w writerFunc) Write(p []byte) (int, error) { w(p); return len(p), nil }

// flushPartial ends a file: a last line without a newline still counts.
func (fl *Follower) flushPartial() {
	if fl.ls.pending() {
		fl.ls.write([]byte{'\n'})
	}
	fl.ls.reset()
}

func (fl *Follower) open() error {
	f, err := os.Open(fl.Path)
	if err != nil {
		return err
	}
	fl.f, fl.off = f, 0
	fl.mu.Lock()
	fl.files = append(fl.files, FileState{Path: fl.Path})
	fl.mu.Unlock()
	return nil
}

// drain reads the open file to EOF.
func (fl *Follower) drain() error {
	buf := make([]byte, 64<<10)
	for {
		n, err := fl.f.Read(buf)
		if n > 0 {
			fl.off += int64(n)
			fl.ls.write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	fl.mu.Lock()
	fl.files[len(fl.files)-1].Offset = fl.off
	fl.mu.Unlock()
	return nil
}

// Poll reads whatever is new, handling rotation and truncation. It is
// called repeatedly by Run, and directly by tests.
func (fl *Follower) Poll() error {
	if fl.f == nil {
		if err := fl.open(); err != nil {
			return err
		}
	}
	if err := fl.drain(); err != nil {
		return err
	}
	cur, err := fl.f.Stat()
	if err != nil {
		return err
	}
	st, err := os.Stat(fl.Path)
	switch {
	case err != nil || !os.SameFile(cur, st):
		// Renamed away (rotation) or removed: the old file is complete
		// once drained; switch to the new one if it exists yet.
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err != nil {
			return nil // keep the old one until a new file appears
		}
		fl.flushPartial()
		fl.mu.Lock()
		fl.files[len(fl.files)-1].Done = true
		fl.reopened++
		fl.mu.Unlock()
		fl.f.Close()
		fl.f = nil
		if err := fl.open(); err != nil {
			return err
		}
		return fl.drain()
	case cur.Size() < fl.off:
		// Truncated in place (logrotate copytruncate).
		if _, err := fl.f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		fl.ls.reset()
		fl.off = 0
		fl.mu.Lock()
		fl.reopened++
		fl.mu.Unlock()
		return fl.drain()
	}
	return nil
}

// Run reads the log until done (no Follow) or forever.
func (fl *Follower) Run(stop <-chan struct{}) {
	fl.init()
	if fl.Path == "-" {
		fl.mu.Lock()
		fl.files = []FileState{{Path: "(stdin)"}}
		fl.mu.Unlock()
		n, err := io.Copy(writerFunc(fl.ls.write), bufio.NewReaderSize(os.Stdin, 64<<10))
		fl.flushPartial()
		fl.mu.Lock()
		fl.files[0].Offset, fl.files[0].Done = n, true
		fl.mu.Unlock()
		fl.setErr(err)
		return
	}
	if fl.Rotated {
		fl.readRotated()
	}
	t := time.NewTicker(fl.Interval)
	defer t.Stop()
	for {
		err := fl.Poll()
		if err != nil {
			fl.setErr(fmt.Errorf("%s: %w", fl.Path, err))
		} else {
			fl.setErr(nil)
		}
		if !fl.Follow {
			if fl.f != nil {
				fl.flushPartial()
				fl.mu.Lock()
				fl.files[len(fl.files)-1].Done = true
				fl.mu.Unlock()
				fl.f.Close()
				fl.f = nil
			}
			return
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}
