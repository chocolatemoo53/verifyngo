package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type viewerCounter struct {
	mu   sync.Mutex
	day  string
	key  [32]byte
	seen map[uint64]struct{}
}

var viewers = &viewerCounter{seen: map[uint64]struct{}{}}

var passedDecisions = map[string]bool{"allow": true, "verified": true, "always_pass": true, "bypass": true, "passive": true}

func init() {
	promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "verifyngo_viewers_today",
		Help: "Distinct addresses that opened a video since 00:00 UTC.",
	}, func() float64 { return float64(viewers.count(time.Now())) })
}

func isVideoPath(p string) bool {
	return p == "/watch" || strings.HasPrefix(p, "/embed/") || strings.HasPrefix(p, "/api/v1/videos/")
}

func (v *viewerCounter) rollover(now time.Time) {
	day := now.UTC().Format(time.DateOnly)
	if day == v.day {
		return
	}
	v.day = day
	rand.Read(v.key[:])
	clear(v.seen)
}

func (v *viewerCounter) add(ip net.IP, now time.Time) {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	} else if !i2pDestNet.Contains(ip) {
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.rollover(now)
	mac := hmac.New(sha256.New, v.key[:])
	mac.Write(ip)
	v.seen[binary.BigEndian.Uint64(mac.Sum(nil))] = struct{}{}
}

func (v *viewerCounter) count(now time.Time) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.rollover(now)
	return len(v.seen)
}
