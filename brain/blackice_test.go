package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func iceBrain(t *testing.T) *brain {
	b := testBrain(t)
	b.S.Countries = map[string]*Country{}
	b.geo["198.51.100.7"] = Geo{CC: "US", Name: "United States"}
	b.mu.Lock()
	b.event(2, "198.51.100.7", "found the open Redis")
	b.mu.Unlock()
	return b
}

func TestBlackIceFollowsTheBans(t *testing.T) {
	b := iceBrain(t)
	h, now := b.city.Homes["198.51.100.7"], time.Now()
	h.Banned = 5 // saved before a restart
	b.iceTick(now)
	if h.Banned != 5 {
		t.Fatal("the saved ban was dropped before CrowdSec answered")
	}
	b.started = true
	b.iceTick(now)
	if h.Banned != 0 {
		t.Fatal("a ban that ended while the brain was off still holds")
	}
	pub := make(chan []byte, 8)
	b.publicClients[pub] = true
	b.banned["198.51.100.7"] = true
	b.iceTick(now)
	if h.Banned != now.Unix() || h.Hits != 1 {
		t.Errorf("banned at %d with %d hits, want %d and 1", h.Banned, h.Hits, now.Unix())
	}
	told := ""
	for len(pub) > 0 {
		told += string(<-pub)
	}
	if !strings.Contains(told, "event: city\n") || strings.Contains(told, "198.51") {
		t.Errorf("the public page was told %q", told)
	}
	b.iceTick(now.Add(time.Hour))
	if h.Banned != now.Unix() {
		t.Error("the start of the ban moved")
	}
	delete(b.banned, "198.51.100.7")
	b.iceTick(now)
	if h.Banned != 0 {
		t.Error("still outside after the ban ended")
	}
}

func TestBlackIceBanFromBeforeTheStart(t *testing.T) {
	b := iceBrain(t)
	h := b.city.Homes["198.51.100.7"]
	h.Last = 777
	b.started, b.banned["198.51.100.7"] = true, true
	b.iceTick(time.Now())
	if h.Banned != 777 {
		t.Errorf("banned at %d, want the last hit", h.Banned)
	}
}

func TestBlackIceStoppedPackets(t *testing.T) {
	b := testBrain(t)
	b.cfg.StoppedFile = filepath.Join(t.TempDir(), "stopped")
	now := time.Now()
	read := func(s string) *float64 {
		os.WriteFile(b.cfg.StoppedFile, []byte(s), 0o600)
		b.ice.read = time.Time{}
		b.ice.readStopped(b.cfg.StoppedFile, now)
		return b.iceView(true, now).Stopped
	}
	stamp := func(ago, n int64) string {
		j, _ := json.Marshal(now.Unix() - ago)
		k, _ := json.Marshal(n)
		return string(j) + " " + string(k) + "\n"
	}
	if r := read(stamp(600, 100)); r != nil {
		t.Errorf("one reading gives a pace of %v", *r)
	}
	if r := read(stamp(300, 145)); r == nil || *r != 9 {
		t.Errorf("got %v, want 9 a minute", r)
	}
	if r := read("rubbish"); r == nil || *r != 9 {
		t.Error("a bad file changed the pace")
	}
	if r := read(stamp(0, 10)); r == nil || *r != 2 { // the rules were loaded again
		t.Errorf("after a reset got %v, want 2", r)
	}
	if b.iceView(true, now.Add(time.Hour)).Stopped != nil {
		t.Error("an old count is still shown")
	}
}

func TestBlackIceAIStaysPrivate(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	b.sessions["a"] = &session{ip: "198.51.100.7", start: now.Add(-time.Minute)}
	if b.iceView(false, now).AI != nil {
		t.Fatal("a plain visitor was taken for an AI")
	}
	b.sessions["a"].aiop = true
	if v := b.iceView(false, now).AI; v == nil || v.Breach {
		t.Errorf("after a minute: %+v", v)
	}
	if v := b.iceView(false, now.Add(iceBreach)).AI; v == nil || !v.Breach {
		t.Errorf("after %v: %+v", iceBreach, v)
	}
	priv, pub := make(chan []byte, 8), make(chan []byte, 8)
	b.clients[priv], b.publicClients[pub] = true, true
	b.iceTick(now)
	if len(priv) != 1 || !strings.Contains(string(<-priv), `"ai"`) {
		t.Error("the private page was not told")
	}
	for len(pub) > 0 {
		if m := string(<-pub); strings.Contains(m, `"ai"`) {
			t.Errorf("the public page was told: %s", m)
		}
	}
	j, _ := json.Marshal(b.cityView(true))
	if strings.Contains(string(j), `"ai"`) {
		t.Error("the public city says that an AI was recognised")
	}
	b.allowIPs["198.51.100.7"] = true
	if b.iceView(false, now).AI != nil {
		t.Error("the owner trying the shell showed up as an AI")
	}
}
