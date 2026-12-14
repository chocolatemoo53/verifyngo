package main

import (
	"net"
	"testing"
	"time"
)

func TestViewerCount(t *testing.T) {
	v := &viewerCounter{seen: map[uint64]struct{}{}}
	noon := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	v.add(net.ParseIP("203.0.113.9"), noon)
	v.add(net.ParseIP("203.0.113.9"), noon)
	v.add(net.ParseIP("2001:db8:1:2::1"), noon)
	v.add(net.ParseIP("2001:db8:1:2::ffff"), noon)
	v.add(net.ParseIP("fc00:dead:beef:4d2f::1"), noon)
	v.add(net.ParseIP("fc00:dead:beef:4d2f::2"), noon)
	if got := v.count(noon); got != 4 {
		t.Fatalf("got %d viewers, want 4", got)
	}
	if got := v.count(noon.Add(13 * time.Hour)); got != 0 {
		t.Fatalf("got %d viewers after midnight, want 0", got)
	}
	for p, want := range map[string]bool{"/watch": true, "/embed/abc": true, "/api/v1/videos/abc": true, "/feed/popular": false, "/watched": false} {
		if isVideoPath(p) != want {
			t.Fatalf("isVideoPath(%q) = %v", p, !want)
		}
	}
}
