package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const readTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func bridgeBrain(t *testing.T) (*brain, http.Handler) {
	t.Helper()
	sum := sha256.Sum256([]byte(readTok))
	b := newBrain(config{DataDir: t.TempDir(), DashUser: "admin", DashPass: "pw", Public: true, ReportToken: "report", ReadTokenHash: hex.EncodeToString(sum[:])})
	b.S.Seconds, b.S.Bans, b.S.AI, b.S.Community, b.S.MazePages = 97200, 212, 3, 15045, 70
	b.S.Stages = [3]int{1, 2, 3}
	b.S.Decoys = map[string]*DecoyStat{"ssh": {Hits: 18, Big: 4, Recent: []DecoyHit{{IP: "198.51.100.4"}}}}
	b.S.Feed = []Event{{IP: "198.51.100.4", Msg: "tries login root / hunter2"}}
	now := float64(time.Now().Unix())
	b.tl = []tlPoint{{now - 8*86400, 1, 1, 1}, {now - 60, 1, 1, 1}, {now - 50, noPlace, 0, 2}}
	return b, b.routes()
}

// The exact answers are a contract with other programs. A new field here must be a choice:
// nothing an attacker wrote, and no address, may ever be in it.
func TestBridgeAnswers(t *testing.T) {
	_, h := bridgeBrain(t)
	for path, want := range map[string]string{
		"/api/bridge/v1/state":     `{"now":0,"seconds":97200,"bans":212,"ai":3,"community":15045,"stages":[1,2,3],"decoys":{"ssh":{"hits":18}}}`,
		"/api/bridge/v1/timelapse": `{"attacks_7d":2}`,
	} {
		w := do(h, "GET", path, "Bearer "+readTok)
		var got, exp any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || json.Unmarshal([]byte(want), &exp) != nil || !reflect.DeepEqual(got, exp) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s headers %v", path, w.Header())
		}
	}
}

func TestBridgeOnAFreshNode(t *testing.T) {
	b, h := bridgeBrain(t)
	b.S.Decoys, b.tl = nil, nil
	if w := do(h, "GET", "/api/bridge/v1/state", "Bearer "+readTok); !strings.Contains(w.Body.String(), `"decoys":{}`) {
		t.Errorf("decoys must be an object: %s", w.Body)
	}
	if w := do(h, "GET", "/api/bridge/v1/timelapse", "Bearer "+readTok); strings.TrimSpace(w.Body.String()) != `{"attacks_7d":0}` {
		t.Errorf("%s", w.Body)
	}
}

func TestReadTokenScope(t *testing.T) {
	_, h := bridgeBrain(t)
	for _, p := range []string{"/", "/api/state", "/api/timelapse", "/api/history", "/api/settings", "/api/weekly", "/api/events", "/api/dossier?ip=198.51.100.4", "/api/machine", "/api/lab", "/api/lab/attacks"} {
		if w := do(h, "GET", p, "Bearer "+readTok); w.Code != 401 {
			t.Errorf("the token opens %s: %d", p, w.Code)
		}
	}
	for _, a := range []string{"", "Bearer ", "Bearer x", "Bearer report", basicPW, "Bearer " + readTok + "0", "Bearer " + bridgeHash()} {
		if w := do(h, "GET", "/api/bridge/v1/state", a); w.Code != 401 || strings.Contains(w.Body.String(), "212") {
			t.Errorf("%q: %d %s", a, w.Code, w.Body)
		}
	}
	if w := do(h, "POST", "/api/bridge/v1/state", "Bearer "+readTok); w.Code != 405 {
		t.Errorf("POST: %d", w.Code)
	}
}

func bridgeHash() string {
	sum := sha256.Sum256([]byte(readTok))
	return hex.EncodeToString(sum[:])
}

func TestBridgeIsOffWithoutAToken(t *testing.T) {
	b, h := bridgeBrain(t)
	for _, v := range []string{"", "not a hash"} {
		b.cfg.ReadTokenHash = v
		for _, a := range []string{"", "Bearer ", "Bearer " + readTok, basicPW} {
			if w := do(h, "GET", "/api/bridge/v1/state", a); w.Code != 404 {
				t.Errorf("hash %q, auth %q: %d", v, a, w.Code)
			}
		}
	}
}
