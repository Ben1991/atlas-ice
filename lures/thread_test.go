package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// threadOn gives the test a seed and a log to read back.
func threadOn(t *testing.T) func() string {
	t.Helper()
	t.Setenv("BAIT_SEED", testSeed)
	f, err := os.Create(filepath.Join(t.TempDir(), "l.log"))
	if err != nil {
		t.Fatal(err)
	}
	old, oldSaid := L.f, plantSaid.m
	L.f, plantSaid.m = f, map[string]time.Time{}
	esConfigIndex(true)
	t.Cleanup(func() { L.f, plantSaid.m = old, oldSaid; esConfigIndex(false) })
	return func() string { b, _ := os.ReadFile(f.Name()); return string(b) }
}

func ask(h http.HandlerFunc, ip, method, path string) string {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = ip + ":4444"
	w := httptest.NewRecorder()
	h(w, r)
	return w.Body.String()
}

func TestWebBaitIsPersonal(t *testing.T) {
	web := http.HandlerFunc(webLures(map[string]bool{"bait": true}).ServeHTTP)
	fixed := ask(web, "198.51.100.7", "GET", "/.env")
	if !strings.Contains(fixed, "DB_PASSWORD="+plantFixed+"\n") {
		t.Fatalf("without a seed: %s", fixed)
	}
	log := threadOn(t)
	a, b := baitPW(testSeed, "198.51.100.7", "web"), baitPW(testSeed, "198.51.100.8", "web")
	for _, p := range []string{"/.env", "/wp-config.php.bak"} {
		one, two := ask(web, "198.51.100.7", "GET", p), ask(web, "198.51.100.8", "GET", p)
		if !strings.Contains(one, a) || !strings.Contains(two, b) || strings.Contains(one+two, plantFixed) {
			t.Errorf("%s: %s\n%s", p, one, two)
		}
	}
	if p := "/.env"; len(ask(web, "198.51.100.7", "GET", p)) != len(fixed) {
		t.Error("the personal file has another size")
	}
	out := log()
	if strings.Count(out, `"trap":"thread"`) != 2 || !strings.Contains(out, `"action":"took","detail":"web /.env"`) {
		t.Errorf("one line per visitor and place:\n%s", out)
	}
	if strings.Contains(out, a) {
		t.Error("the password is in the log")
	}
}

func TestESConfigIndex(t *testing.T) {
	if s := ask(elastic, "198.51.100.7", "GET", "/_cat/indices"); strings.Contains(s, "billing-config") {
		t.Fatalf("without a seed: %s", s)
	}
	log := threadOn(t)
	pw := baitPW(testSeed, "198.51.100.7", "es")
	for _, p := range []string{"/_search", "/billing-config/_search", "/_search?scroll=1m&size=100", "/bill*/_search"} {
		if s := ask(elastic, "198.51.100.7", "GET", p); !strings.Contains(s, pw) {
			t.Errorf("%s: %.300s", p, s)
		}
	}
	if s := ask(elastic, "198.51.100.8", "GET", "/_search"); strings.Contains(s, pw) || !strings.Contains(s, baitPW(testSeed, "198.51.100.8", "es")) {
		t.Error("two visitors, one password")
	}
	var r esSearchResp
	json.Unmarshal([]byte(ask(elastic, "198.51.100.7", "GET", "/billing-config/_search")), &r)
	if len(r.Hits.Hits) != 3 || r.Hits.Total.Value != 3 {
		t.Fatalf("%+v", r.Hits)
	}
	doc := ask(elastic, "198.51.100.7", "GET", "/billing-config/_doc/"+r.Hits.Hits[0].ID)
	if !strings.Contains(doc, `"db_user":"billing"`) || !strings.Contains(doc, pw) {
		t.Errorf("one document: %s", doc)
	}
	cat := ask(elastic, "198.51.100.7", "GET", "/_cat/indices")
	if !strings.HasPrefix(cat, "yellow open billing-config ") || strings.Count(cat, "\n") != 4 {
		t.Errorf("indices:\n%s", cat)
	}
	if s := ask(elastic, "198.51.100.7", "GET", "/billing-config/_mapping"); !strings.Contains(s, `"db_password"`) || strings.Contains(s, "company_name") {
		t.Errorf("mapping: %s", s)
	}
	if s := ask(elastic, "198.51.100.7", "GET", "/_cat/health"); !strings.Contains(s, " 4 4 0 0 4 ") {
		t.Errorf("health: %s", s)
	}
	if s := ask(elastic, "198.51.100.7", "GET", "/_cat/count"); !strings.Contains(s, " 349877\n") {
		t.Errorf("count: %s", s)
	}
	if s := ask(elastic, "198.51.100.7", "GET", "/customers/_search"); strings.Contains(s, "password") {
		t.Error("a password among the customers")
	}
	if out := log(); strings.Count(out, `"trap":"thread"`) != 2 || !strings.Contains(out, `"detail":"es billing-config"`) {
		t.Errorf("log:\n%s", out)
	}
}

func TestDockerCommandIsPersonal(t *testing.T) {
	if s := ask(dockerAPI, "198.51.100.7", "GET", "/containers/json"); !strings.Contains(s, `"Command":"./api --serve"`) {
		t.Fatalf("without a seed: %s", s)
	}
	log := threadOn(t)
	pw := baitPW(testSeed, "198.51.100.7", "docker")
	list := ask(dockerAPI, "198.51.100.7", "GET", "/v1.43/containers/json")
	if !strings.Contains(list, "postgres://billing:"+pw+"@") {
		t.Errorf("list: %s", list)
	}
	if s := ask(dockerAPI, "198.51.100.7", "GET", "/containers/billing-api/json"); !strings.Contains(s, "postgres://billing:"+pw+"@") {
		t.Errorf("inspect: %s", s)
	}
	if s := ask(dockerAPI, "198.51.100.8", "GET", "/containers/json"); strings.Contains(s, pw) {
		t.Error("two visitors, one password")
	}
	if out := log(); strings.Count(out, `"trap":"thread"`) != 2 || !strings.Contains(out, `"detail":"docker billing-api"`) {
		t.Errorf("log:\n%s", out)
	}
}

func TestFTPFileIsPersonal(t *testing.T) {
	log := threadOn(t)
	pw := baitPW(testSeed, "127.0.0.1", "web")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ftpServe(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	say := func(s string) string {
		if s != "" {
			io.WriteString(c, s+"\r\n")
		}
		l, _ := r.ReadString('\n')
		return l
	}
	say("")
	say("USER billing")
	say("PASS " + pw)
	port := strings.Split(say("EPSV"), "|")[3]
	d, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	say("RETR /backups/prod-secrets.json")
	body, _ := io.ReadAll(d)
	say("")
	if !strings.Contains(string(body), pw) || strings.Contains(string(body), plantFixed) {
		t.Errorf("file: %s", body)
	}
	if !strings.Contains(log(), `"detail":"web ftp /backups/prod-secrets.json"`) {
		t.Errorf("log:\n%s", log())
	}
}

// The door opens at the first try, stays open, and only for the right name.
func TestThreadOpensMailAndBitcoin(t *testing.T) {
	log := threadOn(t)
	oldDoor, oldWait := mailDoor, mailRefuseWait
	mailDoor, mailRefuseWait = newMailGate(), 0
	defer func() { mailDoor, mailRefuseWait = oldDoor, oldWait }()
	web, btc := baitPW(testSeed, "198.51.100.7", "web"), baitPW(testSeed, "198.51.100.7", "btc")
	if mailLogin("smtp", "203.0.113.5", "root", web) || mailLogin("smtp", "203.0.113.5", "billing_app", btc) {
		t.Error("it opens to anyone")
	}
	// from another address than the one that took it
	if !mailLogin("imap", "203.0.113.6", "billing_app@office.lan", web) || !mailLogin("imap", "203.0.113.6", "billing_app@office.lan", web) {
		t.Error("the planted password does not open")
	}
	if mailLogin("imap", "203.0.113.6", "root", "whatever") || mailLogin("imap", "203.0.113.6", "root", "whatever") || mailLogin("imap", "203.0.113.6", "root", "whatever") {
		t.Error("once in with one login, another works too")
	}
	if !strings.Contains(log(), "billing_app@office.lan / "+web+" (try 1)") {
		t.Errorf("log:\n%s", log())
	}
	if !btcCredsOK("backup", btc) || btcCredsOK("root", btc) || btcCredsOK("backup", web) || !btcCredsOK(MachineBTCRpcUser, MachineBTCRpcPass) {
		t.Error("the Bitcoin node")
	}
	os.Unsetenv("BAIT_SEED")
	mailDoor = newMailGate()
	if btcCredsOK("backup", btc) || mailLogin("smtp", "203.0.113.9", "billing_app", web) {
		t.Error("it opens without a seed")
	}
}
