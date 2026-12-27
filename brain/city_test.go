package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func cityEv(ip, cc, msg string) Event { return Event{Stage: 2, IP: ip, CC: cc, Msg: msg} }

func TestCityNobodyMoves(t *testing.T) {
	c := &city{}
	c.init()
	where := map[string][3]int{}
	taken := map[[3]int]string{}
	for i := range 900 {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, i%250)
		h := c.hit(ip, []string{"US", "US", "CN", "DE", "??"}[i%5], 0, int64(1000+i))
		at := [3]int{h.X, h.Y, h.Lot}
		if other := taken[at]; other != "" {
			t.Fatalf("%s and %s share the lot %v", ip, other, at)
		}
		if h.X >= -1 && h.X <= 1 && h.Y >= -1 && h.Y <= 1 {
			t.Fatalf("%s built on the plaza of the tower: %v", ip, at)
		}
		taken[at], where[ip] = ip, at
	}
	owner := map[[2]int]string{}
	for ip, at := range where {
		h := c.Homes[ip]
		if at != [3]int{h.X, h.Y, h.Lot} {
			t.Fatalf("%s moved", ip)
		}
		b := [2]int{h.X, h.Y}
		if owner[b] != "" && owner[b] != h.CC {
			t.Fatalf("block %v has both %s and %s", b, owner[b], h.CC)
		}
		owner[b] = h.CC
	}
}

func TestCityPullsDownTheSmallOldOnes(t *testing.T) {
	c := &city{}
	c.init()
	const day = 86400
	tower := c.hit("203.0.113.1", "FR", 0, 0)
	tower.Hits = 4000
	for i := range cityMax - 1 {
		c.hit(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "US", 0, int64(day+i))
	}
	if len(c.Homes) != cityMax {
		t.Fatalf("%d buildings", len(c.Homes))
	}
	c.hit("203.0.113.2", "US", 0, 30*day)
	if n := len(c.Homes); n != cityMax-cityRoom+1 {
		t.Errorf("%d buildings after the demolition", n)
	}
	if c.Homes["203.0.113.1"] == nil {
		t.Error("the tower went before the one-hit visitors")
	}
	if c.Homes["10.0.0.0"] != nil || c.Homes["203.0.113.2"] == nil {
		t.Error("the oldest visitor stayed, or the newcomer has no home")
	}
	if len(c.lots) != len(c.Homes) {
		t.Errorf("%d lots for %d buildings", len(c.lots), len(c.Homes))
	}
}

func TestCityCountsHitsOnly(t *testing.T) {
	b := testBrain(t)
	b.S.Countries = map[string]*Country{}
	b.allowIPs["203.0.113.9"] = true
	b.geo["198.51.100.7"] = Geo{CC: "US", Name: "United States"}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cityKnock("198.51.100.7", "eth")
	b.event(2, "198.51.100.7", "probed something")
	b.event(1, "198.51.100.7", "trapped in the fake SSH banner")
	b.event(1, "198.51.100.7", "broke free after 3 min")
	b.event(3, "198.51.100.7", "banned on every port for 4 h")
	b.eventK(3, "198.51.100.7", "reported", "report")
	b.event(3, "198.51.100.8", "banned by CrowdSec") // the community list: it never came here
	b.event(2, "203.0.113.9", "the owner trying things")
	if len(b.city.Homes) != 1 {
		t.Fatalf("%d buildings, want 1", len(b.city.Homes))
	}
	h := b.city.Homes["198.51.100.7"]
	if h.Hits != 2 || h.CC != "US" || h.Door != 5 {
		t.Errorf("got %+v, want 2 hits from US through Wallets", h)
	}
}

// A new trap without a door would land in Remote shell without anyone noticing.
func TestCityEveryTrapHasADoor(t *testing.T) {
	src, err := os.ReadFile("lures.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	cases := strings.Join(regexp.MustCompile(`(?m)^\s*case "[a-z0-9]+/.*$`).FindAllString(string(src), -1), "\n")
	for _, m := range regexp.MustCompile(`"([a-z0-9]+)/[a-z]+"`).FindAllStringSubmatch(cases, -1) {
		n++
		if _, ok := cityTrapDoor[m[1]]; !ok {
			t.Errorf("trap %q has no door", m[1])
		}
	}
	if n < 60 {
		t.Fatalf("only %d trap actions found", n)
	}
	for _, s := range species {
		if cityGroup[s.ID] == 0 {
			t.Errorf("species %q has no group", s.ID)
		}
	}
}

func TestCityDoorFromTheWords(t *testing.T) {
	for msg, want := range map[string]string{
		"connected to the fake SMTP daemon":                            "Mail",
		"SMTP credentials info@example.com / x · refused":              "Mail",
		"got into the fake mailbox (IMAP) with a / b":                  "Mail",
		"tried to relay spam: x":                                       "Mail",
		"found the open Redis":                                         "Databases",
		"found the open Elasticsearch":                                 "Databases",
		"found the open vector database":                               "Databases",
		"found the Pulsar admin API":                                   "Databases",
		"tries login ftp / ftp":                                        "Remote shell",
		"direct command: redis-cli ping":                               "Remote shell",
		"$ cat wallet.dat":                                             "Remote shell",
		"router# enable":                                               "Remote shell",
		"docker exec sh -c redis-cli":                                  "Remote shell",
		"found the open Docker API":                                    "Remote shell",
		"went for the wallet in the shell":                             "Remote shell",
		"trapped in the fake SSH banner":                               "Remote shell",
		"found the open Ollama (11434)":                                "Web and AI",
		"probed the LLM honeypot: /":                                   "Web and AI",
		"found the WebLogic console":                                   "Web and AI",
		"FTP credentials anonymous / x":                                "Files",
		"connected to the fake FTP server":                             "Files",
		"probed the Ethereum node (eth_blockNumber)":                   "Wallets",
		"tried to unlock the wallet":                                   "Wallets",
		"got into the Bitcoin RPC with the password from bitcoin.conf": "Wallets",
	} {
		if got := cityDoors[cityDoorOf(msg)]; got != want {
			t.Errorf("%q: %s, want %s", msg, got, want)
		}
	}
}

func TestCityComesBackFromDisk(t *testing.T) {
	dir := t.TempDir()
	b := newBrain(config{DataDir: dir})
	b.allowIPs["203.0.113.9"] = true
	past := func(ago time.Duration, ip, msg string) {
		b.hist.add(Event{T: time.Now().UTC().Add(-ago).Format(time.RFC3339), Stage: 2, IP: ip, CC: "NL", Msg: msg})
	}
	past(50*time.Hour, "198.51.100.1", "found the open Redis")
	past(26*time.Hour, "198.51.100.1", "wiped the Redis (FLUSHALL)")
	past(25*time.Hour, "203.0.113.9", "found the open Redis")
	past(24*time.Hour, "198.51.100.2", "found the open Ollama (x)")
	b.cityBackfill()
	h := b.city.Homes["198.51.100.1"]
	if len(b.city.Homes) != 2 || h == nil || h.Hits != 2 || h.Door != 1 || h.Last-h.First != 24*3600 {
		t.Fatalf("got %d buildings, %+v", len(b.city.Homes), h)
	}
	b.citySave(true)
	at := *h

	// a restart: what is saved is not counted twice, what came after is added
	b = newBrain(config{DataDir: dir})
	b.city.At = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	b.hist.add(Event{T: time.Now().UTC().Format(time.RFC3339), Stage: 2, IP: "198.51.100.1", CC: "NL", Msg: "found the open Redis"})
	b.cityBackfill()
	got := b.city.Homes["198.51.100.1"]
	if got.Hits != 3 || got.X != at.X || got.Y != at.Y || got.Lot != at.Lot {
		t.Errorf("after a restart %+v, was %+v", got, at)
	}
}

func TestCityPublicHidesTheAddress(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashUser, b.cfg.DashPass = "u", "p"
	h := b.routes()
	get := func(path string, login bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("accept-encoding", "gzip")
		if login {
			r.SetBasicAuth("u", "p")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	pub := make(chan []byte, 8)
	b.publicClients[pub] = true
	b.S.Countries = map[string]*Country{}
	b.geo["198.51.100.77"] = Geo{CC: "US", Name: "United States"}
	b.mu.Lock()
	b.event(2, "198.51.100.77", "found the open Redis")
	b.mu.Unlock()

	for _, p := range []string{"/public/api/city", "/public/city"} {
		if w := get(p, true); w.Code != 404 {
			t.Errorf("%s answers %d with the public page off", p, w.Code)
		}
	}
	for _, p := range []string{"/api/city", "/city"} {
		if w := get(p, false); w.Code != 401 {
			t.Errorf("%s answers %d without a login", p, w.Code)
		}
	}
	b.cfg.Public = true
	read := func(path string) (string, map[string]any) {
		z, err := gzip.NewReader(get(path, true).Body)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(z)
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return string(raw), v
	}
	raw, v := read("/public/api/city")
	row := v["homes"].([]any)[0].([]any)
	if len(row) != 10 || strings.Contains(raw, "198.51") || strings.Contains(raw, "#") || int64(row[6].(float64))%60 != 0 {
		t.Errorf("the public city says too much: %s", raw)
	}
	raw, _ = read("/api/city")
	if !strings.Contains(raw, "198.51.100.77") {
		t.Error("the private city has no address")
	}
	seen := false
	for len(pub) > 0 {
		if m := string(<-pub); strings.HasPrefix(m, "event: city\n") {
			seen = true
			if strings.Contains(m, "198.51") || strings.Contains(m, "#") {
				t.Errorf("the public stream says too much: %s", m)
			}
		}
	}
	if !seen {
		t.Error("no city event on the public stream")
	}
}

func TestCityBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "city.json"), []byte(`{"homes":{"198.51.100.1":null,"198.51.100.2":{"x":3,"y":3,"n":99}}}`), 0o640)
	b := newBrain(config{DataDir: dir})
	if len(b.city.Homes) != 0 {
		t.Errorf("kept %v", b.city.Homes)
	}
	b.city.hit("198.51.100.3", "US", 0, 5)
}
