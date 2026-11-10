package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var errNoPrefixes = errors.New("no prefixes returned")

type whoisRADb struct {
	Addr       string
	Timeout    time.Duration
	Attempts   int
	RetryDelay time.Duration
}

func (w *whoisRADb) FetchASNets(asn int) ([]net.IPNet, error) {
	attempts := w.Attempts
	if attempts < 1 {
		attempts = 3
	}
	delay := w.RetryDelay
	if delay == 0 {
		delay = 2 * time.Second
	}
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var nets []net.IPNet
		nets, err = w.fetchOnce(asn)
		if err == nil || errors.Is(err, errNoPrefixes) {
			return nets, err
		}
		if attempt < attempts {
			time.Sleep(delay * time.Duration(attempt))
		}
	}
	return nil, fmt.Errorf("after %d attempts: %w", attempts, err)
}

func (w *whoisRADb) fetchOnce(asn int) ([]net.IPNet, error) {
	conn, err := net.DialTimeout("tcp", w.Addr, w.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(w.Timeout))

	query := fmt.Sprintf("-i origin AS%d\n", asn)
	if _, err := conn.Write([]byte(query)); err != nil {
		return nil, err
	}

	s := bufio.NewScanner(conn)
	seen := map[string]struct{}{}
	var out []net.IPNet
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "route:") || strings.HasPrefix(line, "route6:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			prefix := strings.TrimSpace(parts[1])
			_, n, err := net.ParseCIDR(prefix)
			if err != nil || n == nil {
				continue
			}
			key := n.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, *n)
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w for AS%d", errNoPrefixes, asn)
	}
	return out, nil
}
