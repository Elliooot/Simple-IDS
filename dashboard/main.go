// Command simpleids-dashboard serves a web dashboard over a SimpleIDS
// JSON log: alert timeline, top sources, top rules and stats charts.
//
//	simpleids-dashboard -log logs/ids.log            # follow the live log
//	simpleids-dashboard -log run.log -follow=false   # one offline run
//	./SimpleIDS -r x.pcap -l - -q | simpleids-dashboard -log -
//
// It only reads the log: it does not link libpcap, needs no privileges
// and listens on 127.0.0.1 unless told otherwise.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	logPath := flag.String("log", "logs/ids.log", "SimpleIDS JSON log to read (- for stdin)")
	listen := flag.String("listen", "127.0.0.1:8080", "address to serve on")
	follow := flag.Bool("follow", true, "keep reading new lines (and follow log rotation)")
	rotated := flag.Bool("rotated", true, "first read rotated files LOG.N ... LOG.1")
	interval := flag.Duration("poll", time.Second, "how often to check the log for new lines")
	maxAlerts := flag.Int("max-alerts", 200000, "alerts kept in memory (oldest dropped first)")
	maxStats := flag.Int("max-stats", 50000, "stats events kept in memory")
	allowHost := flag.String("allow-host", "",
		"extra Host header names to accept, comma separated (loopback names are always accepted)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [options]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *maxAlerts < 1 || *maxStats < 1 {
		log.Fatal("-max-alerts and -max-stats must be positive")
	}

	if *logPath != "-" {
		if _, err := os.Stat(*logPath); err != nil && !(*follow && errors.Is(err, os.ErrNotExist)) {
			log.Fatalf("cannot read log: %v", err)
		}
	}

	store := NewStore(*maxAlerts, *maxStats)
	fl := &Follower{Path: *logPath, Rotated: *rotated && *logPath != "-", Follow: *follow,
		Interval: *interval, Store: store}
	stop := make(chan struct{})
	go fl.Run(stop)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	srv := &Server{Store: store, Follower: fl, Started: time.Now().UTC(),
		AllowedHosts: allowedHosts(ln.Addr(), *allowHost)}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	}()

	log.Printf("reading %s, serving http://%s/", *logPath, ln.Addr())
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// allowedHosts returns the Host names a loopback listener accepts, or
// nil (accept any) for a listener on another address: there the user
// chose to expose it and names it however their network does.
func allowedHosts(addr net.Addr, extra string) map[string]bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return nil
	}
	hosts := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	for _, h := range strings.Split(extra, ",") {
		if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
			hosts[h] = true
		}
	}
	return hosts
}
