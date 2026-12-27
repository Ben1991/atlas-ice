package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func tryLogin(h http.Handler, remote, realIP, pass string) int {
	r := httptest.NewRequest("GET", "/api/state", nil)
	r.RemoteAddr = remote + ":4000"
	if realIP != "" {
		r.Header.Set("X-Real-IP", realIP)
	}
	if pass != "" {
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:"+pass)))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestLoginGuessesAreLimited(t *testing.T) {
	b, h := routeBrain(t, "")
	const me, bot = "198.51.100.7", "203.0.113.8"
	for i := range loginTries {
		if c := tryLogin(h, "127.0.0.1", bot, fmt.Sprint("guess", i)); c != 401 {
			t.Fatalf("guess %d: %d", i, c)
		}
	}
	if c := tryLogin(h, "127.0.0.1", bot, "pw"); c != 429 {
		t.Errorf("the right password after too many wrong ones: %d", c)
	}
	if c := tryLogin(h, "127.0.0.1", bot, ""); c != 429 {
		t.Errorf("no password while locked: %d", c)
	}
	if c := tryLogin(h, "127.0.0.1", me, "pw"); c != 200 {
		t.Errorf("somebody else is locked out: %d", c)
	}
	b.logins.mu.Lock()
	b.logins.by[bot].until = time.Now().Add(-time.Second)
	b.logins.mu.Unlock()
	if c := tryLogin(h, "127.0.0.1", bot, "pw"); c != 200 {
		t.Errorf("after the wait: %d", c)
	}
}

// An open page with an old password asks again and again: that is one wrong password, not many.
func TestSameWrongPasswordCountsOnce(t *testing.T) {
	_, h := routeBrain(t, "")
	for range 5 * loginTries {
		tryLogin(h, "127.0.0.1", "198.51.100.7", "old")
		tryLogin(h, "127.0.0.1", "198.51.100.7", "")
	}
	if c := tryLogin(h, "127.0.0.1", "198.51.100.7", "pw"); c != 200 {
		t.Errorf("%d", c)
	}
}

func TestLoginLimitWho(t *testing.T) {
	b, h := routeBrain(t, "")
	guess := func(remote, real string) int {
		for i := range loginTries {
			tryLogin(h, remote, real, fmt.Sprint(real, i))
		}
		return tryLogin(h, remote, real, "pw")
	}
	b.allowIPs["198.51.100.9"] = true
	if c := guess("127.0.0.1", "198.51.100.9"); c != 200 {
		t.Errorf("an allowed address was locked out: %d", c)
	}
	if c := guess("127.0.0.1", ""); c != 200 { // an SSH tunnel, or `atlas-ice report now`
		t.Errorf("the server itself was locked out: %d", c)
	}
	if guess("127.0.0.1", "2001:db8:1:2::1"); tryLogin(h, "127.0.0.1", "2001:db8:1:2:ffff::9", "pw") != 429 {
		t.Error("a new address in the same IPv6 network starts over")
	}
	for i := range loginTries { // not through the proxy: the header is the visitor's own
		tryLogin(h, "203.0.113.20", fmt.Sprintf("203.0.113.%d", 100+i), fmt.Sprint("w", i))
	}
	if c := tryLogin(h, "203.0.113.20", "203.0.113.200", "pw"); c != 429 {
		t.Errorf("a made-up header gets around the limit: %d", c)
	}
}

func TestLoginMemoryIsBounded(t *testing.T) {
	b, h := routeBrain(t, "")
	for i := range loginMax + 50 {
		tryLogin(h, "127.0.0.1", fmt.Sprintf("198.18.%d.%d", i>>8, i&255), "x")
	}
	if n := len(b.logins.by); n > loginMax {
		t.Errorf("%d addresses kept", n)
	}
}

func TestReportNowNeedsTheHeader(t *testing.T) {
	_, h := routeBrain(t, "")
	if w := do(h, "POST", "/api/weekly/now", basicPW); w.Code != 405 {
		t.Errorf("a form on another site could ask for it: %d", w.Code)
	}
}
