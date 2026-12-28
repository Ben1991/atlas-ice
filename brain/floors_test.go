package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func climb(b *brain) {
	b.onShell(shellMeta("Start", "s1", "", nil))
	b.onShell(shellMeta("Interaction", "s1", "ssh backup@10.20.0.12", map[string]string{"reached": "nas-01", "at": "backup@nas-01"}))
	b.onShell(shellMeta("Interaction", "s1", "ssh ops@10.20.0.21", map[string]string{"host": "backup@nas-01", "reached": "vault-01", "at": "ops@vault-01"}))
	b.onShell(shellMeta("Interaction", "s1", "vault status", map[string]string{"host": "ops@vault-01", "at": "ops@vault-01"}))
}

func TestThirdHostIsBookedOnce(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 1000
	climb(b)
	b.onShell(shellMeta("Interaction", "s1", "ssh ops@10.20.0.21 id", map[string]string{"reached": "vault-01"}))
	g, p := b.game(), b.S.Profiles["198.51.100.7"]
	if g.SecondHosts != 1 || g.ThirdHosts != 1 || !p.SecondHost || !p.ThirdHost || g.Unlocked["second_floor"] == "" || g.Unlocked["third_floor"] == "" {
		t.Fatalf("%d and %d, %v", g.SecondHosts, g.ThirdHosts, g.Unlocked)
	}
	if h := b.sessions["s1"].cmds[2].Host; h != "ops@vault-01" {
		t.Fatalf("host %q", h)
	}
	n := 0
	for _, e := range b.S.Feed {
		if e.Msg == movedOn[2] && e.Kind == "floor" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d lines in the feed: %+v", n, b.S.Feed)
	}
	if d := b.dossier("198.51.100.7"); d["reached"] != "vault-01" {
		t.Fatalf("dossier: %v", d["reached"])
	}
}

// Straight from the first server, without ever seeing the second.
func TestThirdHostWithoutTheSecond(t *testing.T) {
	b := testBrain(t)
	b.onShell(shellMeta("Start", "o1", "ssh ops@10.20.0.21 id", map[string]string{"reached": "vault-01"}))
	if g := b.game(); g.SecondHosts != 0 || g.ThirdHosts != 1 {
		t.Fatalf("%d and %d", g.SecondHosts, g.ThirdHosts)
	}
	if b.banAfter("198.51.100.7") != nasBanAfter {
		t.Fatal("the ban does not wait")
	}
}

func TestFloors(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 1000
	now := time.Now()
	climb(b)
	b.floorSeen("198.51.100.8", 1, now.Add(-2*24*time.Hour))
	b.floorSeen("198.51.100.9", 1, now.Add(-8*24*time.Hour)) // more than a week ago
	b.allowIPs = map[string]bool{"198.51.100.10": true}
	b.floorSeen("198.51.100.10", 1, now)
	f := b.floorsView(now)
	if len(f) != 3 || f[0].Name != "office" || f[1].Name != "nas-01" || f[2].Name != "vault-01" {
		t.Fatalf("%+v", f)
	}
	if f[0].Now != 0 || f[1].Now != 0 || f[2].Now != 1 { // one person is on one floor
		t.Fatalf("now %+v", f)
	}
	if f[0].Week < 2 || f[1].Week != 1 || f[2].Week != 1 || !f[2].Ever {
		t.Fatalf("week %+v", f)
	}
	if w := f[2].Who; len(w) != 1 || w[0].IP != "198.51.100.7" || !w[0].Now || w[0].Name == "" {
		t.Fatalf("who %+v", w)
	}
	for _, w := range f[0].Who {
		if w.IP == "198.51.100.9" || w.IP == "198.51.100.10" {
			t.Fatalf("%s is on the list", w.IP)
		}
	}
	b.onShell(shellMeta("Interaction", "s1", "exit", map[string]string{"host": "ops@vault-01", "at": "backup@nas-01"}))
	if f = b.floorsView(now); f[2].Now != 0 || f[1].Now != 1 || f[2].Week != 1 {
		t.Fatalf("back down: %+v", f)
	}
	b.onShell(shellMeta("End", "s1", "", nil))
	if f = b.floorsView(now); f[1].Now != 0 {
		t.Fatalf("gone: %+v", f)
	}
}

func TestTheRouterIsNotTheOffice(t *testing.T) {
	b := testBrain(t)
	b.onShell(strings.Replace(shellMeta("Start", "t1", "", nil), `"SSH"`, `"TELNET"`, 1))
	if f := b.floorsView(time.Now()); f[0].Now != 0 || f[0].Week != 0 {
		t.Fatalf("%+v", f[0])
	}
}

// The first start after the update finds who was here in the events on disk.
func TestFloorsAreReadBack(t *testing.T) {
	b := testBrain(t)
	day := time.Now().UTC().Add(-26 * time.Hour)
	var out strings.Builder
	for _, e := range []Event{
		{Stage: 2, IP: "198.51.100.20", Msg: "got into the fake shell"},
		{Stage: 2, IP: "198.51.100.21", Msg: "direct command: uname -a"},
		{Stage: 2, IP: "198.51.100.21", Msg: "moved on to the second fake server (nas-01)"},
		{Stage: 2, IP: "198.51.100.22", Msg: "logged into the fake router (Telnet)"},
	} {
		e.T = day.Format(time.RFC3339)
		j, _ := json.Marshal(e)
		out.Write(append(j, '\n'))
	}
	if err := os.MkdirAll(b.hist.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.hist.dir, day.Format("2006-01-02")+".jsonl"), []byte(out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	b.city.At = time.Now().UTC().Format(time.RFC3339) // the city itself has them already
	b.cityBackfill()
	f := b.floorsView(time.Now())
	if f[0].Week != 2 || f[1].Week != 1 || f[2].Week != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestFloorsStayPrivate(t *testing.T) {
	b := testBrain(t)
	b.cfg.Public = true
	b.cfg.BanAfterCmds = 1000
	pub := make(chan []byte, 200)
	priv := make(chan []byte, 200)
	b.publicClients[pub], b.clients[priv] = true, true
	climb(b)
	b.onShell(shellMeta("Interaction", "s1", "ping vault-01", map[string]string{"host": "backup@nas-01", "at": "backup@nas-01"}))
	b.onShell(shellMeta("Start", "o1", "ssh ops@vault-01 id", map[string]string{"reached": "vault-01"}))
	b.mu.Lock()
	b.iceTick(time.Now())
	b.floorsTick(time.Now())
	b.broadcast("game", b.gameFor(false), b.gameFor(true))
	b.mu.Unlock()
	var out, in strings.Builder
	for len(pub) > 0 {
		out.Write(<-pub)
	}
	for len(priv) > 0 {
		in.Write(<-priv)
	}
	for _, p := range []string{"/public/api/state", "/public/api/city"} {
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		out.WriteString(w.Body.String())
	}
	b.onShell(shellMeta("End", "s1", "", nil)) // and its replay
	b.mu.Lock()
	r, _ := json.Marshal(map[string]any{"replay": b.publicReplay(), "live": b.publicLiveView()})
	b.mu.Unlock()
	out.Write(r)
	if !strings.Contains(string(r), `"cmd":"ssh [email]"`) {
		t.Errorf("the rest of the session is missing: %s", r)
	}
	for _, bad := range []string{"floors", "third_floor", "Third floor", "third fake server", "thirdHost", "vault-01", "10.20.0.21", "vault status", "198.51.100.7"} {
		if strings.Contains(out.String(), bad) {
			i := strings.Index(out.String(), bad)
			t.Errorf("the public page is told %q: %.300s", bad, out.String()[max(0, i-200):])
		}
	}
	for _, want := range []string{"event: floors", "third fake server (vault-01)"} {
		if !strings.Contains(in.String(), want) {
			t.Errorf("the private page is not told %q", want)
		}
	}
	if j, _ := json.Marshal(b.cityView(false)); !strings.Contains(string(j), `"floors":[{"name":"office"`) {
		t.Error("no floors in the private city")
	}
}

func TestFloorsAreBounded(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	for i := range floorMax {
		b.floorSeen(fmt.Sprintf("198.18.%d.%d", i/250, i%250), 1, now.Add(time.Duration(i-floorMax)*time.Second))
	}
	b.floorSeen("198.51.100.7", 1, now)
	m := b.city.Floors[0]
	if len(m) > floorMax || m["198.51.100.7"] == 0 || m["198.18.0.0"] != 0 {
		t.Fatalf("%d addresses, the new one at %d", len(m), m["198.51.100.7"])
	}
	b.floorSeen("127.0.0.1", 1, now)
	if m["127.0.0.1"] != 0 {
		t.Error("this server is on the list")
	}
}

// The page has the tower, says what one looks at, and can open the dossier it links to.
func TestTheCityPageHasTheTower(t *testing.T) {
	city, _ := os.ReadFile("public/city.html")
	index, _ := os.ReadFile("public/index.html")
	for _, want := range []string{"How far attackers got inside the fake company. Nothing to do here.", "'index.html#ip='+w.ip", "addEventListener('floors'"} {
		if !strings.Contains(string(city), want) {
			t.Errorf("city.html lacks %q", want)
		}
	}
	for _, want := range []string{"#ip=", "third_floor:", "floor:['Third floor'"} {
		if !strings.Contains(string(index), want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	for _, bad := range []string{"vault-01", "nas-01"} { // the public page is the same file
		if strings.Contains(string(city), bad) {
			t.Errorf("city.html names %s", bad)
		}
	}
	if strings.Contains(string(index), "vault-01") {
		t.Error("index.html names vault-01")
	}
}
