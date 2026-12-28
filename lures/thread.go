package main

// The passwords planted in what the decoys hand out (baitpw.go). Everything else in a
// file stays the same, so its size does too: only the password is the visitor's own.
// Who got one is said to the brain, never which.

import (
	"strings"
	"sync"
	"time"
)

const plantFixed = "Spr1ngtime!2024" // what everybody finds without BAIT_SEED

var plantSaid = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// planted puts ip's own password for place into body, which it is about to receive.
func planted(ip, place, what, body string) string {
	pw := baitPW(baitSeed(), ip, place)
	if pw == "" || !strings.Contains(body, plantFixed) {
		return body
	}
	plantTook(ip, place, what)
	return strings.ReplaceAll(body, plantFixed, pw)
}

// plantTook logs it once an hour: a dump asks for the same page many times.
func plantTook(ip, place, what string) {
	k, now := baitVisitor(ip)+"|"+place, time.Now()
	plantSaid.Lock()
	fresh := now.Sub(plantSaid.m[k]) >= time.Hour
	if fresh {
		if len(plantSaid.m) >= 20000 {
			plantSaid.m = map[string]time.Time{}
		}
		plantSaid.m[k] = now
	}
	plantSaid.Unlock()
	if fresh {
		L.put("thread", ip, "took", place+" "+what)
	}
}
