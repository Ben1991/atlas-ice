package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

// The dashboard password can be tried from anywhere: ten different wrong ones from an
// address and it has to wait. The same wrong one again tells a guesser nothing and is what
// a page left open with an old password sends, so it counts once.
const (
	loginTries = 10
	loginWait  = 10 * time.Minute
	loginMax   = 4096 // addresses remembered
)

type loginSeen struct {
	wrong [][32]byte
	until time.Time // forgotten after this
}

type logins struct {
	mu sync.Mutex
	by map[string]*loginSeen
}

// loginFrom is the address to hold a wrong password against, or "" for nobody: the server
// itself, an SSH tunnel, an address the operator allowed. Only the local proxy is believed
// about who is calling.
func (b *brain) loginFrom(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		ip = net.ParseIP(behindCloudflare(r.Header.Get("X-Real-IP"), r.Header))
	}
	if ip == nil || ip.IsLoopback() {
		return ""
	}
	b.mu.Lock()
	ok := b.allowed(ip.String())
	b.mu.Unlock()
	if ok {
		return ""
	}
	if ip.To4() == nil { // one customer has a whole /64
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	return ip.String()
}

// wait is how long the address must still wait, 0 if it may try.
func (l *logins) wait(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.by[ip]; s != nil && len(s.wrong) >= loginTries {
		return max(0, time.Until(s.until))
	}
	return 0
}

func (l *logins) failed(ip string, cred [32]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	s := l.by[ip]
	if s == nil || now.After(s.until) {
		if s == nil && len(l.by) >= loginMax {
			l.forget(now)
		}
		s = &loginSeen{}
		if l.by == nil {
			l.by = map[string]*loginSeen{}
		}
		l.by[ip] = s
	}
	if slices.Contains(s.wrong, cred) || len(s.wrong) >= loginTries {
		return
	}
	s.wrong, s.until = append(s.wrong, cred), now.Add(loginWait)
	if len(s.wrong) == loginTries {
		log.Printf("dashboard: %d wrong passwords from %s, locked for %s", loginTries, ip, loginWait)
	}
}

// forget drops what has expired, or the entry closest to it when nothing has.
func (l *logins) forget(now time.Time) {
	old := ""
	for ip, s := range l.by {
		if now.After(s.until) {
			delete(l.by, ip)
		} else if old == "" || s.until.Before(l.by[old].until) {
			old = ip
		}
	}
	if len(l.by) >= loginMax {
		delete(l.by, old)
	}
}

// authOK checks the dashboard password; a wait above 0 means it was not even looked at.
func (b *brain) authOK(r *http.Request) (ok bool, wait time.Duration) {
	if b.cfg.DashPass == "" {
		return true, 0
	}
	ip := b.loginFrom(r)
	if ip != "" {
		if wait = b.logins.wait(ip); wait > 0 {
			return false, wait
		}
	}
	u, p, sent := r.BasicAuth()
	if !sent {
		return false, 0
	}
	got, want := sha256.Sum256([]byte(u+":"+p)), sha256.Sum256([]byte(b.cfg.DashUser+":"+b.cfg.DashPass))
	if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
		return true, 0
	}
	if ip != "" {
		b.logins.failed(ip, got)
	}
	return false, 0
}

func (b *brain) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok, wait := b.authOK(r)
		switch {
		case ok:
			h(w, r)
		case wait > 0:
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "Too many wrong passwords: try again in a few minutes", http.StatusTooManyRequests)
		default:
			w.Header().Set("WWW-Authenticate", `Basic realm="ATLAS ICE"`)
			http.Error(w, "Access denied", http.StatusUnauthorized)
		}
	}
}
