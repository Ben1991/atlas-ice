package main

// Who the fake shell let in, with which user and password, and whether it then typed anything.
// The shell writes the outcome in the login event itself (admission.go in its patches), so a
// login is still counted once. Lines of an older shell do not say it, and nothing is guessed
// for them. Only the private card shows this: outside, it would tell when the door opens.

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	letMax    = 500 // entries kept
	letPerIP  = 20  // of one address, so that it cannot push the others out
	letConns  = 16  // connections of an entry whose commands are counted
	letUses   = 20  // other addresses noted for a user and password
	letCommon = 5   // with more than these, everybody tries it and it says nothing
	letKeep   = 180 * 24 * time.Hour
)

type letUse struct {
	IP string `json:"ip"`
	At int64  `json:"at"`
	In bool   `json:"in"`
}

type letEntry struct {
	IP    string    `json:"ip"`
	Proto string    `json:"proto"`
	User  string    `json:"user"`
	PW    string    `json:"pw"`
	Key   string    `json:"key"` // of the user and password as typed: the two above are cut to be shown
	How   string    `json:"how"`
	N     int       `json:"n"`
	Cmds  int       `json:"cmds"`
	At    int64     `json:"at"`
	Last  int64     `json:"last"`
	Conns []string  `json:"conns,omitempty"`
	Uses  []*letUse `json:"uses,omitempty"` // by others, on the first entry with this user and password
}

func (b *brain) letFile() string { return filepath.Join(b.cfg.DataDir, "letin.json") }

func (b *brain) letLoad() {
	raw, err := os.ReadFile(b.letFile())
	if err == nil {
		err = json.Unmarshal(raw, &b.let)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("letin: letin.json is broken (%v), starting again", err)
		b.let = nil
	}
	b.let = slices.DeleteFunc(b.let, func(x *letEntry) bool { return x == nil })
	for _, x := range b.let {
		x.Uses = slices.DeleteFunc(x.Uses, func(u *letUse) bool { return u == nil })
	}
}

func (b *brain) letSave() {
	if !b.letDirty {
		return
	}
	b.letDirty = false
	old := time.Now().Add(-letKeep).Unix()
	b.let = slices.DeleteFunc(b.let, func(x *letEntry) bool { return x.Last < old })
	writeJSON(b.letFile(), b.let)
}

// letLogin books a login the shell says it accepted, and one refused when the same user and
// password had worked for somebody else. Call with b.mu held.
func (b *brain) letLogin(at time.Time, proto, ip, addr, user, pw, how string) {
	if how == "" || ip == "" || b.allowed(ip) || b.isSelf(ip) || strings.Contains(pw, threadHidden) { // our own passwords: thread.go
		return
	}
	in, now := how != "no", at.Unix()
	sum := sha256.Sum256([]byte(user + "\x00" + pw))
	key := hex.EncodeToString(sum[:12])
	var mine, first *letEntry
	for _, x := range b.let {
		if x.IP == ip {
			x.Conns = slices.DeleteFunc(x.Conns, func(c string) bool { return c == addr }) // the port is used again
		}
		if x.Key != key {
			continue
		}
		if first == nil {
			first = x
		}
		if x.IP == ip && x.Proto == proto {
			mine = x
		}
	}
	// what always opens is tried by everybody
	if first != nil && first.IP != ip && first.How != "list" {
		b.letDirty = true
		i := slices.IndexFunc(first.Uses, func(u *letUse) bool { return u.IP == ip })
		switch {
		case i >= 0:
			first.Uses[i].In = first.Uses[i].In || in
		case len(first.Uses) < letUses:
			first.Uses = append(first.Uses, &letUse{ip, now, in})
		}
	}
	if !in {
		return
	}
	b.letDirty = true
	if mine == nil {
		b.letRoom(ip)
		mine = &letEntry{IP: ip, Proto: proto, User: plain(user, 40), PW: plain(pw, 60), Key: key, At: now}
		b.let = append(b.let, mine)
	}
	mine.N++
	mine.Last, mine.How = now, plain(how, 10)
	if addr != "" {
		mine.Conns = append(mine.Conns[max(len(mine.Conns)-letConns+1, 0):], addr)
	}
}

// letRoom makes place for one more entry of ip.
func (b *brain) letRoom(ip string) {
	drop := func(of func(*letEntry) bool) {
		at := -1
		for i, x := range b.let {
			if of(x) && (at < 0 || x.Last < b.let[at].Last) {
				at = i
			}
		}
		if at >= 0 {
			b.let = slices.Delete(b.let, at, at+1)
		}
	}
	n := 0
	for _, x := range b.let {
		if x.IP == ip {
			n++
		}
	}
	if n >= letPerIP {
		drop(func(x *letEntry) bool { return x.IP == ip })
	}
	if len(b.let) >= letMax {
		drop(func(*letEntry) bool { return true })
	}
}

// letTyped counts a command for the entry its connection began with. Call with b.mu held.
func (b *brain) letTyped(ip, addr string) {
	if addr == "" {
		return
	}
	for _, x := range b.let {
		if x.IP == ip && slices.Contains(x.Conns, addr) {
			x.Cmds++
			b.letDirty = true
			return
		}
	}
}

type letView struct {
	At   int64  `json:"at"`
	User string `json:"user"`
	PW   string `json:"pw"`
	How  string `json:"how"`
	Door string `json:"door"`
	N    int    `json:"n"`
	Cmds int    `json:"cmds"`
}

type letUseView struct {
	At     int64  `json:"at"`
	IP     string `json:"ip"`
	Before int64  `json:"before"` // when it had worked for the first
	User   string `json:"user"`
	PW     string `json:"pw"`
	In     bool   `json:"in"`
}

type letCommonView struct {
	At   int64  `json:"at"`
	User string `json:"user"`
	PW   string `json:"pw"`
	N    int    `json:"n"`
	More bool   `json:"more"` // the count stopped there
}

// letOf is what a card says: how it got in, who used the same user and password after it, and
// whom it had them in common with. Nil when there is nothing.
func (b *brain) letOf(ip string) map[string]any {
	in, back, used, common := []letView{}, []letUseView{}, []letUseView{}, []letCommonView{}
	for _, x := range b.let {
		if x.IP == ip {
			in = append(in, letView{x.At, x.User, x.PW, x.How, threadDoor(x.Proto), x.N, x.Cmds})
			if n := len(x.Uses); n > letCommon {
				common = append(common, letCommonView{x.At, x.User, x.PW, n, n >= letUses})
			}
		}
		if len(x.Uses) > letCommon {
			continue
		}
		for _, u := range x.Uses {
			switch ip {
			case x.IP:
				back = append(back, letUseView{u.At, u.IP, x.At, x.User, x.PW, u.In})
			case u.IP:
				used = append(used, letUseView{u.At, x.IP, x.At, x.User, x.PW, u.In})
			}
		}
	}
	if len(in)+len(back)+len(used) == 0 {
		return nil
	}
	slices.SortStableFunc(in, func(x, y letView) int { return cmp.Compare(x.At, y.At) })
	return map[string]any{"in": in[max(len(in)-8, 0):], "back": back[max(len(back)-8, 0):], "used": used[max(len(used)-8, 0):], "common": common[max(len(common)-3, 0):]}
}
