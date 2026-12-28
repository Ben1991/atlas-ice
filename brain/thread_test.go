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

const (
	thrSeed = "0123456789abcdef-test"
	thrA    = "203.0.113.41" // it takes the password
	thrB    = "198.51.100.42"
)

func thrBrain(t *testing.T) *brain {
	t.Helper()
	t.Setenv("BAIT_SEED", thrSeed)
	b := testBrain(t)
	b.cfg.DashPass, b.cfg.Public = "x", true
	return b
}

func thrLure(b *brain, trap, ip, action, detail string) {
	b.threadIn("lures", b.onLure)(fmt.Sprintf(`{"t":"x","trap":%q,"ip":%q,"action":%q,"detail":%q}`, trap, ip, action, detail))
}

var thrPort = 4000 // of the connection the next events come from

func thrShell(b *brain, ip, status, user, pw, cmd, out string, meta map[string]string) {
	raw, _ := json.Marshal(map[string]any{"event": map[string]any{"Protocol": "SSH", "SourceIp": ip, "RemoteAddr": fmt.Sprintf("%s:%d", ip, thrPort), "Status": status, "ID": "s" + ip,
		"User": user, "Password": pw, "Command": cmd, "CommandOutput": out, "Metadata": meta}})
	b.threadIn("shell", b.onShell)(string(raw))
}

// everything the brain keeps on disk
func thrDisk(t *testing.T, b *brain) string {
	t.Helper()
	b.save()
	var all strings.Builder
	filepath.Walk(b.cfg.DataDir, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			raw, _ := os.ReadFile(p)
			all.Write(raw)
		}
		return nil
	})
	return all.String()
}

func TestThreadComesBackFromElsewhere(t *testing.T) {
	b := thrBrain(t)
	pw := baitPW(thrSeed, thrA, "web")
	thrLure(b, "thread", thrA, "took", "web /.env")
	if h := b.wk.Traps["thread"]; h != nil {
		t.Error("a planted password counts as a visit to a trap")
	}
	private, public := make(chan []byte, 200), make(chan []byte, 200)
	b.clients[private], b.publicClients[public] = true, true
	for n := 1; n <= 3; n++ {
		thrLure(b, "smtp", thrB, "login", fmt.Sprintf("billing@example.com / %s (try %d)", pw, n))
	}
	if len(b.thread.Uses) != 1 {
		t.Fatalf("%d uses", len(b.thread.Uses))
	}
	u := b.thread.Uses[0]
	if u.IP != thrB || u.Owner != thrA || u.Place != "web" || u.Door != "smtp" || !u.In || u.N != 3 || u.User != "billing@example.com" {
		t.Fatalf("%+v", u)
	}
	n := 0
	for _, e := range b.S.Feed {
		if e.Kind == "thread" {
			n++
		}
	}
	if g := b.game(); n != 1 || g.Returns != 1 || g.Unlocked["ariadne"] == "" {
		t.Errorf("%d events, %d returns, achievement %q", n, g.Returns, g.Unlocked["ariadne"])
	}
	// both cards tell it
	gave, used := b.threadOf(thrA), b.threadOf(thrB)
	if len(gave["took"].([]threadTookView)) != 1 || len(gave["back"].([]threadUseView)) != 1 || gave["back"].([]threadUseView)[0].IP != thrB || gave["back"].([]threadUseView)[0].Took == 0 {
		t.Errorf("who took it: %+v", gave)
	}
	if x := used["used"].([]threadUseView); len(x) != 1 || x[0].From != thrA || x[0].What != "/.env" || len(used["took"].([]threadTookView)) != 0 {
		t.Errorf("who used it: %+v", used)
	}
	// the password is nowhere, and the public page knows nothing
	if d := thrDisk(t, b); strings.Contains(d, pw) || strings.Contains(d, thrSeed) {
		t.Error("the password or the seed is on disk")
	}
	b.mu.Lock()
	b.broadcast("game", b.gameFor(false), b.gameFor(true))
	b.mu.Unlock()
	var pub strings.Builder
	for len(public) > 0 {
		pub.Write(<-public)
	}
	for _, p := range []string{"/public/api/state", "/public/", "/public/api/city"} {
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || w.Body.Len() < 50 {
			t.Fatalf("%s: %d, %d bytes", p, w.Code, w.Body.Len())
		}
		if p == "/public/" { // the page is one for both: only what it is given counts
			continue
		}
		pub.WriteString(w.Body.String())
	}
	for _, bad := range []string{pw, "ariadne", "Ariadne", "given to", `"thread"`, thrSeed} {
		if strings.Contains(pub.String(), bad) {
			t.Errorf("the public page says %q", bad)
		}
	}
	if len(b.wall().Passwords) != 0 || len(b.wk.Passwords) != 0 || len(b.S.Profiles[thrB].Passlog) != 0 {
		t.Errorf("walls %v week %v families %v", b.wall().Passwords, b.wk.Passwords, b.S.Profiles[thrB].Passlog)
	}
	if _, c := abuseReport(b.S.Profiles[thrB]); strings.Contains(c, pw) || strings.Contains(c, "given") {
		t.Errorf("report %q", c)
	}
	for _, x := range b.S.Profiles[thrB].Timeline {
		if strings.Contains(x.Msg, "given") || strings.Contains(x.Msg, pw) {
			t.Errorf("a copied report would say %q", x.Msg)
		}
	}
	if b.S.Bans != 0 {
		t.Error("a return banned someone")
	}
}

func TestThreadThroughTheShell(t *testing.T) {
	b := thrBrain(t)
	pw := baitPW(thrSeed, thrA, "ps")
	thrShell(b, thrA, "Interaction", "", "", "ps aux", "backup 2643 --pass "+pw+" --dest", map[string]string{"took": "ps"})
	if len(b.thread.Takes) != 1 || b.thread.Takes[0].Place != "ps" || b.thread.Takes[0].Owner != thrA {
		t.Fatalf("%+v", b.thread.Takes)
	}
	// the visitor itself types it in the shell: it never left
	thrShell(b, thrA, "Interaction", "", "", "mysql -p"+pw, "ERROR", nil)
	if len(b.thread.Uses) != 0 {
		t.Errorf("%+v", b.thread.Uses[0])
	}
	// an attempt, then the session it opened
	thrShell(b, thrB, "Stateless", "backup", pw, "", "", nil)
	if u := b.thread.Uses; len(u) != 1 || u[0].In || u[0].Door != "ssh" {
		t.Fatalf("%+v", u)
	}
	thrShell(b, "203.0.113.77", "Start", "backup", "", "", "", nil) // somebody else's session
	thrPort++
	thrShell(b, thrB, "Start", "backup", "", "id", "uid=0", nil) // its own, on another connection
	thrPort--
	if b.thread.Uses[0].In {
		t.Fatal("let in by a session that is not its own")
	}
	thrShell(b, thrB, "Start", "backup", "", "", "", nil) // as the shell logs it: without the password
	if u := b.thread.Uses; len(u) != 1 || !u[0].In || u[0].N != 1 {
		t.Fatalf("%+v", u[0])
	}
	// refused, then in with a password of its list
	thrShell(b, "203.0.113.78", "Stateless", "root", pw, "", "", nil)
	thrShell(b, "203.0.113.78", "Stateless", "root", "123456", "", "", nil)
	thrShell(b, "203.0.113.78", "Start", "root", "", "id", "uid=0", nil)
	if u := b.thread.Uses; len(u) != 2 || u[1].In {
		t.Fatalf("%+v", u[1])
	}
	b.thread.Uses = b.thread.Uses[:1]
	// it finds the machine of the first, and its passwords
	bank := baitPW(thrSeed, thrA, "bank")
	thrShell(b, thrB, "Interaction", "", "", "cat /srv/invoices/bank_credentials.txt", "pass: "+bank, map[string]string{"took": "bank", "owner": thrA})
	thrShell(b, thrB, "Interaction", "", "", "echo "+bank, bank, nil)
	if len(b.thread.Takes) != 2 || b.thread.Takes[1].IP != thrB || b.thread.Takes[1].Owner != thrA || len(b.thread.Uses) != 1 {
		t.Fatalf("%+v %+v", b.thread.Takes, b.thread.Uses)
	}
	s := b.sessions["s"+thrB]
	if s == nil || strings.Contains(fmt.Sprint(s.cmds), bank) || !strings.Contains(s.cmds[0].Out, "pass: "+threadHidden) {
		t.Errorf("the session shows %v", s)
	}
	if d := thrDisk(t, b); strings.Contains(d, pw) || strings.Contains(d, bank) {
		t.Error("a password is on disk")
	}
}

func TestThreadOtherDoors(t *testing.T) {
	b := thrBrain(t)
	pw := baitPW(thrSeed, thrA, "docker")
	thrLure(b, "thread", thrA, "took", "docker billing-api")
	thrLure(b, "wp", thrA, "login", "admin / "+pw+" (try 1)")
	thrLure(b, "imap", thrB, "login", "root / "+pw+" (try 1, refused)")
	b.threadIn("gopot", b.onGoPot)(`{"level":"info","src_ip":"` + thrB + `","type":"ftp","command":"auth_user","user":"billing","pass":"` + pw + `"}`)
	b.threadIn("galah", b.onGalah)(`{"msg":"x","srcIP":"` + thrB + `","httpRequest":{"method":"POST","request":"/login","body":"p=` + strings.ReplaceAll(pw, "!", "%21") + `"}}`)
	got := map[string]bool{}
	for _, u := range b.thread.Uses {
		got[fmt.Sprint(u.IP, " ", u.Door, " ", u.In)] = true
	}
	for _, want := range []string{thrA + " wp false", thrB + " imap false", thrB + " ftp true", thrB + " web false"} {
		if !got[want] {
			t.Errorf("no %q in %v", want, got)
		}
	}
	if v := b.threadOf(thrA)["back"].([]threadUseView); len(v) != 4 {
		t.Errorf("%d came back", len(v))
	}
}

// Whoever it was made for need not be known to have taken it, only to have been here.
func TestThreadFindsTheOwner(t *testing.T) {
	b := thrBrain(t)
	old := baitPW(thrSeed, "2001:db8:1:2::7", "bank")
	line := `{"trap":"pop3","ip":"` + thrB + `","action":"login","detail":"accounting / ` + old + ` (try 1)"}`
	if out := b.threadSee("lures", line); strings.Contains(out, old) || len(b.thread.Uses) != 1 || b.thread.Uses[0].Owner != "" {
		t.Errorf("a stranger's: %q %+v", out, b.thread.Uses)
	}
	b.city.Homes["2001:db8:1:2::9"] = &cityHome{Last: time.Now().Unix()}
	thrLure(b, "imap", thrB, "login", "accounting / "+old+" (try 1)")
	if u := b.thread.Uses[1]; u.Owner != "2001:db8:1:2::/64" {
		t.Errorf("owner %q", u.Owner)
	}
	if v := b.threadOf("2001:db8:1:2::9"); v == nil || len(v["back"].([]threadUseView)) != 1 {
		t.Errorf("the card of the same network: %v", v)
	}
	if v := b.threadOf(thrB)["used"].([]threadUseView); v[1].From != "2001:db8:1:2::9" {
		t.Errorf("no address to open: %+v", v[1])
	}
}

func TestThreadLeavesOursAlone(t *testing.T) {
	b := thrBrain(t)
	b.allowIPs = map[string]bool{thrB: true}
	pw := baitPW(thrSeed, thrA, "web")
	thrLure(b, "thread", thrB, "took", "web /.env")
	thrLure(b, "smtp", thrB, "login", "billing / "+pw+" (try 1)")
	if len(b.thread.Takes)+len(b.thread.Uses) != 0 || b.game().Returns != 0 {
		t.Error("an allowed address is in the thread")
	}
	t.Setenv("BAIT_SEED", "")
	line := `{"trap":"smtp","detail":"billing / ` + pw + `"}`
	if out := b.threadSee("lures", line); out != line || b.threadOf(thrA) != nil {
		t.Errorf("without a seed: %q", out)
	}
	// words of the same shape that are not ours stay readable
	t.Setenv("BAIT_SEED", thrSeed)
	line = `{"trap":"smtp","detail":"billing / Zzzzz!Qqqqq1234 (try 1)"}`
	if out := b.threadSee("lures", line); out != line {
		t.Errorf("%q", out)
	}
}

func TestThreadIsKept(t *testing.T) {
	b := thrBrain(t)
	thrLure(b, "thread", thrA, "took", "es billing-config")
	b.thread.Takes = append(b.thread.Takes, &threadTake{IP: "203.0.113.9", Owner: "203.0.113.9", Place: "web", At: time.Now().Add(-threadKeep - time.Hour).Unix()})
	for i := range threadMax + 50 {
		b.thread.Uses = append(b.thread.Uses, &threadUse{IP: thrB, Owner: thrA, Place: "es", Door: fmt.Sprint(i), At: time.Now().Unix(), Last: time.Now().Unix()})
	}
	b.threadDirty = true
	b.save()
	c := newBrain(b.cfg)
	if len(c.thread.Takes) != 1 || c.thread.Takes[0].What != "billing-config" || len(c.thread.Uses) != threadMax || c.thread.Uses[0].Door != "50" {
		t.Errorf("%d takes, %d uses", len(c.thread.Takes), len(c.thread.Uses))
	}
	os.WriteFile(b.threadFile(), []byte(`{"takes":[null],"uses":[null]}`), 0o640)
	if c = newBrain(b.cfg); len(c.thread.Takes)+len(c.thread.Uses) != 0 {
		t.Error("empty rows")
	}
	c.threadOf(thrA)
}
