package main

import (
	"bufio"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func fakeWhois(t *testing.T, handle func(n int32, conn net.Conn)) (string, *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var calls int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := atomic.AddInt32(&calls, 1)
			go func() {
				defer conn.Close()
				bufio.NewReader(conn).ReadString('\n')
				handle(n, conn)
			}()
		}
	}()
	return ln.Addr().String(), &calls
}

func TestWhoisRetriesAfterTimeout(t *testing.T) {
	addr, calls := fakeWhois(t, func(n int32, conn net.Conn) {
		if n == 1 {
			time.Sleep(300 * time.Millisecond)
			return
		}
		conn.Write([]byte("route: 203.0.113.0/24\nroute6: 2001:db8::/32\n"))
	})
	w := &whoisRADb{Addr: addr, Timeout: 100 * time.Millisecond, RetryDelay: time.Millisecond}
	nets, err := w.FetchASNets(64500)
	if err != nil {
		t.Fatalf("expected success after a retry, got %v", err)
	}
	if len(nets) != 2 || atomic.LoadInt32(calls) != 2 {
		t.Fatalf("got %d prefixes after %d calls", len(nets), atomic.LoadInt32(calls))
	}
}

func TestWhoisDoesNotRetryEmptyAnswer(t *testing.T) {
	addr, calls := fakeWhois(t, func(n int32, conn net.Conn) {})
	w := &whoisRADb{Addr: addr, Timeout: time.Second, RetryDelay: time.Millisecond}
	_, err := w.FetchASNets(64512)
	if !errors.Is(err, errNoPrefixes) || atomic.LoadInt32(calls) != 1 {
		t.Fatalf("got %v after %d calls", err, atomic.LoadInt32(calls))
	}
}

func TestWhoisGivesUpAfterAttempts(t *testing.T) {
	addr, calls := fakeWhois(t, func(n int32, conn net.Conn) { time.Sleep(300 * time.Millisecond) })
	w := &whoisRADb{Addr: addr, Timeout: 50 * time.Millisecond, Attempts: 3, RetryDelay: time.Millisecond}
	if _, err := w.FetchASNets(64500); err == nil || atomic.LoadInt32(calls) != 3 {
		t.Fatalf("got %v after %d calls", err, atomic.LoadInt32(calls))
	}
}
