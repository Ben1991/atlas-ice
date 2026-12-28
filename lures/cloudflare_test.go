package main

import (
	"net/http"
	"testing"
)

func TestBehindCloudflare(t *testing.T) {
	for _, c := range []struct{ from, header, want string }{
		{"172.70.1.2", "203.0.113.7", "203.0.113.7"},
		{"::ffff:172.70.1.2", "203.0.113.7", "203.0.113.7"},
		{"2606:4700::1", "2001:db8::7", "2001:db8::7"},
		{"172.70.1.2", "", "172.70.1.2"},
		{"172.70.1.2", "not an address", "172.70.1.2"},
		{"198.51.100.9", "203.0.113.7", "198.51.100.9"}, // anyone can send the header
	} {
		h := http.Header{}
		if c.header != "" {
			h.Set("CF-Connecting-IP", c.header)
		}
		if got := behindCloudflare(c.from, h); got != c.want {
			t.Errorf("from %s saying %q: %s, want %s", c.from, c.header, got, c.want)
		}
	}
}

func TestBaitTakenThroughCloudflare(t *testing.T) {
	r, _ := http.NewRequest("GET", "/.env", nil)
	r.RemoteAddr = "127.0.0.1:4000"
	r.Header.Set("X-Forwarded-For", "172.70.1.2")
	r.Header.Set("CF-Connecting-IP", "203.0.113.8")
	if got := clientIP(r); got != "203.0.113.8" {
		t.Fatalf("blamed %s", got)
	}
	r.RemoteAddr, r.Header = "198.51.100.9:4000", http.Header{"Cf-Connecting-Ip": {"203.0.113.8"}}
	if got := clientIP(r); got != "198.51.100.9" {
		t.Fatalf("believed a stranger: %s", got)
	}
}
