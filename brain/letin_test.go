package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

const letPW = "Harbor-Lamp-7"

func letTry(b *brain, ip, user, pw, how string) {
	var meta map[string]string
	if how != "" {
		meta = map[string]string{"admitted": how}
	}
	thrShell(b, ip, "Stateless", user, pw, "", "", meta)
}

func letCard(t *testing.T, b *brain, ip string) (c struct {
	In         []letView
	Back, Used []letUseView
	Common     []letCommonView
}, raw string) {
	t.Helper()
	d := b.dossier(ip)
	j, err := json.Marshal(d["letin"])
	if err != nil || json.Unmarshal(j, &c) != nil {
		t.Fatal(err)
	}
	return c, string(j)
}

func TestLetInAndTypedNothing(t *testing.T) {
	b := thrBrain(t)
	for _, pw := range []string{"one-1", "two-2"} {
		letTry(b, thrA, "deploy", pw, "no")
	}
	if _, raw := letCard(t, b, thrA); raw != "null" {
		t.Errorf("refused, but the card says %s", raw)
	}
	letTry(b, thrA, "deploy", letPW, "tries")
	c, _ := letCard(t, b, thrA)
	if len(c.In) != 1 || c.In[0].PW != letPW || c.In[0].User != "deploy" || c.In[0].How != "tries" || c.In[0].Cmds != 0 || c.In[0].N != 1 || c.In[0].Door != "SSH" {
		t.Fatalf("%+v", c)
	}
	if n := b.S.Profiles[thrA].Logins; n != 3 {
		t.Errorf("%d logins counted, want 3", n)
	}
	// a session, its commands, and somebody else's
	thrShell(b, thrA, "Start", "deploy", "", "", "", nil)
	thrShell(b, thrA, "Interaction", "deploy", "", "id", "uid=0", nil)
	thrShell(b, thrA, "Interaction", "deploy", "", "w", "", nil)
	thrPort++
	thrShell(b, thrA, "Start", "deploy", "", "uname", "Linux", nil) // a connection that began before we listened
	letTry(b, thrA, "deploy", letPW, "tries")
	thrShell(b, thrA, "Start", "deploy", "", "uname", "Linux", nil)
	thrPort--
	thrShell(b, thrA, "Interaction", "deploy", "", "exit", "", nil) // the first one is still open
	if c, _ = letCard(t, b, thrA); len(c.In) != 1 || c.In[0].Cmds != 4 || c.In[0].N != 2 {
		t.Fatalf("%+v", c.In)
	}
	// it lasts a restart
	b.save()
	n := &brain{cfg: b.cfg}
	if n.letLoad(); len(n.let) != 1 || n.let[0].Cmds != 4 {
		t.Errorf("after a restart: %+v", n.let)
	}
}

func TestLetInOldShellSaysNothing(t *testing.T) {
	b := thrBrain(t)
	letTry(b, thrA, "deploy", letPW, "")
	thrShell(b, thrA, "Start", "deploy", "", "id", "uid=0", nil)
	if _, raw := letCard(t, b, thrA); raw != "null" || len(b.let) != 0 {
		t.Errorf("guessed %s", raw)
	}
}

func TestLetInSamePairElsewhere(t *testing.T) {
	b := thrBrain(t)
	letTry(b, thrA, "deploy", letPW, "tries")
	letTry(b, thrB, "root", letPW, "no") // another user
	letTry(b, thrB, "deploy", letPW, "no")
	letTry(b, thrB, "deploy", letPW, "tries")
	a, _ := letCard(t, b, thrA)
	c, _ := letCard(t, b, thrB)
	if len(a.Back) != 1 || a.Back[0].IP != thrB || !a.Back[0].In || len(a.Used) != 0 {
		t.Errorf("the first: %+v", a)
	}
	if len(c.Used) != 1 || c.Used[0].IP != thrA || !c.Used[0].In || len(c.In) != 1 || len(c.Back) != 0 {
		t.Errorf("the second: %+v", c)
	}
	// what always opens links nobody
	letTry(b, thrA, "root", "123456", "list")
	letTry(b, thrB, "root", "123456", "list")
	if a, _ = letCard(t, b, thrA); len(a.In) != 2 || len(a.Back) != 1 {
		t.Errorf("a common password: %+v", a)
	}
	// nor does one that everybody tries
	for i := 1; i <= 30; i++ {
		letTry(b, fmt.Sprintf("198.51.100.%d", 100+i), "deploy", letPW, "no")
	}
	a, _ = letCard(t, b, thrA)
	c, _ = letCard(t, b, thrB)
	if len(a.Back) != 0 || len(c.Used) != 0 || len(a.Common) != 1 || a.Common[0].N != letUses || !a.Common[0].More {
		t.Errorf("tried by many: %+v %+v", a, c)
	}
}

func TestLetInLimits(t *testing.T) {
	b := thrBrain(t)
	letTry(b, thrB, "deploy", letPW, "tries")
	for i := range 60 {
		letTry(b, thrA, "deploy", fmt.Sprintf("Cedar-%d", i), "tries")
	}
	if len(b.let) != 1+letPerIP || b.let[0].IP != thrB {
		t.Errorf("one address holds %d entries", len(b.let)-1)
	}
	for i := range letMax + 50 {
		letTry(b, fmt.Sprintf("198.18.%d.%d", i/200, 1+i%200), "deploy", fmt.Sprintf("Maple-%d", i), "tries")
	}
	if len(b.let) != letMax {
		t.Errorf("%d entries", len(b.let))
	}
	long := strings.Repeat("x", 3000) + "\x1b[2J"
	letTry(b, thrA, long, long+"1", "tries")
	letTry(b, thrB, long, long+"2", "tries")
	x := b.let[len(b.let)-1]
	if len(x.PW) > 80 || len(x.User) > 60 || len(b.let[len(b.let)-2].Uses) != 0 {
		t.Errorf("%d and %d characters, uses %v", len(x.PW), len(x.User), b.let[len(b.let)-2].Uses)
	}
	n := len(b.let)
	b.allowIPs = map[string]bool{"203.0.113.90": true}
	letTry(b, "203.0.113.90", "deploy", "Birch-1", "tries")
	if len(b.let) != n || b.let[n-1].IP == "203.0.113.90" {
		t.Error("an allowed address is written down")
	}
}

func TestLetInLeavesBaitPasswordsAlone(t *testing.T) {
	b := thrBrain(t)
	pw := baitPW(thrSeed, thrA, "web")
	letTry(b, thrB, "backup", pw, "found")
	if len(b.let) != 0 || strings.Contains(thrDisk(t, b), pw) {
		t.Error("a bait password is told twice")
	}
}

func TestLetInStaysPrivate(t *testing.T) {
	b := thrBrain(t)
	sum := sha256.Sum256([]byte("read-token"))
	public := make(chan []byte, 400)
	b.publicClients[public] = true
	thrShell(b, thrA, "Start", "deploy", "", "id", "uid=0", nil)
	before := map[string]string{}
	pages := []string{"/public/api/state", "/public/api/city", "/public/api/timelapse", "/api/bridge/v1/state", "/api/bridge/v1/timelapse"}
	get := func(p string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("Authorization", "Bearer read-token")
		b.routes().ServeHTTP(w, r)
		return w.Body.String()
	}
	b.cfg.ReadTokenHash = hex.EncodeToString(sum[:])
	for _, p := range pages {
		before[p] = get(p)
	}
	if !strings.Contains(before[pages[0]], "{") || !strings.Contains(before[pages[3]], `"bans"`) {
		t.Fatalf("the pages do not answer: %.80q %.80q", before[pages[0]], before[pages[3]])
	}
	letTry(b, thrA, "deploy", letPW, "tries")
	letTry(b, thrB, "deploy", letPW, "tries")
	b.save()
	out := ""
	for _, p := range pages {
		out += get(p)
	}
	for len(public) > 0 {
		out += string(<-public)
	}
	for _, bad := range []string{"letin", "admitted", `"tries"`, `"how"`} {
		if strings.Contains(out, bad) {
			t.Errorf("outside one reads %q", bad)
		}
	}
	if _, c := abuseReport(b.S.Profiles[thrA]); strings.Contains(c, letPW) || strings.Contains(c, "let in") {
		t.Errorf("report %q", c)
	}
	for _, x := range b.S.Profiles[thrA].Timeline {
		if strings.Contains(x.Msg, "let in") {
			t.Errorf("a copied report would say %q", x.Msg)
		}
	}
}
