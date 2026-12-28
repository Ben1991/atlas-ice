package main

import (
	"net/http"
	"testing"
	"time"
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

func TestCloudflareIsNeverBanned(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.verifyDelay = time.Hour
	b.netLookup = func(string) *NetInfo { return nil }
	const edge = "172.70.1.2"
	b.banTrap(edge, "took a bait file", "bait")
	if len(f.alerts) != 0 || b.pushed[edge] {
		t.Fatal("a Cloudflare address was banned")
	}
	if err := b.manualBan(edge, "", "x"); err == nil {
		t.Fatal("a Cloudflare address was banned by hand")
	}
}

func TestLoginBehindCloudflareLocksOnlyTheGuesser(t *testing.T) {
	b, _ := routeBrain(t, "")
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:4000"
	r.Header.Set("X-Real-IP", "172.70.1.2")
	r.Header.Set("CF-Connecting-IP", "203.0.113.8")
	if got := b.loginFrom(r); got != "203.0.113.8" {
		t.Fatalf("held against %s", got)
	}
}
