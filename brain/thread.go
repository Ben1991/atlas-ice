package main

// Ariadne's thread. The passwords lying around in the decoys are made for the visitor who
// finds them (baitpw.go), so one that is tried somewhere else, by anybody, says who took it.
// Every log line passes here before the rest of the brain reads it: what came back is written
// down, and the password itself goes no further, so no page, report or file ever holds it.
// It only listens: nobody is banned for it, and the public page never hears of it.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	threadHidden   = "********"
	threadMax      = 500
	threadKeep     = 180 * 24 * time.Hour
	threadVisitors = 5000 // the latest visitors, one of whom a password was made for
	threadXP       = 100
)

type threadTake struct {
	IP    string `json:"ip"`
	Owner string `json:"owner"` // who it was made for: itself, or whose machine it was let into
	Place string `json:"place"`
	What  string `json:"what,omitempty"` // the file or document, when the place alone does not say
	At    int64  `json:"at"`
	Last  int64  `json:"last"`
}

type threadUse struct {
	IP    string `json:"ip"`
	Owner string `json:"owner,omitempty"` // "" when it was here too long ago to be found
	Place string `json:"place"`
	Door  string `json:"door"`
	User  string `json:"user,omitempty"`
	In    bool   `json:"in"` // it got in
	N     int    `json:"n"`
	At    int64  `json:"at"`
	Last  int64  `json:"last"`
}

type threadState struct {
	Takes []*threadTake `json:"takes"`
	Uses  []*threadUse  `json:"uses"`
}

// as typed, or in a web form
var reThreadPW = regexp.MustCompile(`[A-Z][a-z]{4}(?:[!._-]|%21)[A-Z][a-z]{4}[0-9]{4}`)

func (b *brain) threadFile() string { return filepath.Join(b.cfg.DataDir, "thread.json") }

func (b *brain) threadLoad() {
	raw, err := os.ReadFile(b.threadFile())
	if err == nil {
		err = json.Unmarshal(raw, &b.thread)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("thread: thread.json is broken (%v), starting again", err)
		b.thread = threadState{}
	}
	t := &b.thread
	t.Takes = slices.DeleteFunc(t.Takes, func(x *threadTake) bool { return x == nil })
	t.Uses = slices.DeleteFunc(t.Uses, func(x *threadUse) bool { return x == nil })
}

func (b *brain) threadSave() {
	if !b.threadDirty {
		return
	}
	b.threadDirty = false
	t, old := &b.thread, time.Now().Add(-threadKeep).Unix()
	t.Takes = slices.DeleteFunc(t.Takes, func(x *threadTake) bool { return max(x.At, x.Last) < old })
	t.Uses = slices.DeleteFunc(t.Uses, func(x *threadUse) bool { return max(x.At, x.Last) < old })
	t.Takes = t.Takes[max(len(t.Takes)-threadMax, 0):]
	t.Uses = t.Uses[max(len(t.Uses)-threadMax, 0):]
	writeJSON(b.threadFile(), t)
}

// ---------- reading the logs ----------

// threadIn stands between a log and who reads it.
func (b *brain) threadIn(source string, next func(string)) func(string) {
	return func(line string) { next(b.threadSee(source, line)) }
}

// threadSee writes down what a line tells and returns it without our passwords.
func (b *brain) threadSee(source, line string) string {
	seed := baitSeed()
	if seed == "" {
		return line
	}
	if source == "shell" {
		b.threadShell(line)
	}
	seen := map[string]bool{}
	out := reThreadPW.ReplaceAllStringFunc(line, func(s string) string {
		pw := strings.Replace(s, "%21", "!", 1)
		if baitPlace(seed, pw) == "" {
			return s
		}
		if !seen[pw] {
			seen[pw] = true
			b.threadBack(seed, source, line, s, pw)
		}
		return threadHidden
	})
	return out
}

// threadClean is threadSee for the logs read again from the start: it only hides.
func threadClean(line []byte) []byte {
	seed := baitSeed()
	if seed == "" || !reThreadPW.Match(line) {
		return line
	}
	return reThreadPW.ReplaceAllFunc(line, func(s []byte) []byte {
		if baitPlace(seed, string(bytes.Replace(s, []byte("%21"), []byte("!"), 1))) == "" {
			return s
		}
		return []byte(threadHidden)
	})
}

type threadShellLine struct {
	Event struct {
		Protocol, SourceIp, RemoteAddr, Status, User, Password, Command string
		Metadata                                                        map[string]string
	} `json:"event"`
}

// threadShell books what the shell says beside a password: whose files were read, and that
// a session began on the connection where one was typed, so it got in.
func (b *brain) threadShell(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !strings.Contains(line, `"took"`) && (len(b.threadConn) == 0 || !strings.Contains(line, `"Start"`) && !strings.Contains(line, `"Stateless"`)) {
		return
	}
	var j threadShellLine
	if json.Unmarshal([]byte(line), &j) != nil {
		return
	}
	if u := b.threadConn[j.Event.RemoteAddr]; u != nil && (j.Event.Status == "Start" || j.Event.Status == "Stateless") {
		if j.Event.Status == "Start" {
			u.In, b.threadDirty = true, true
		}
		delete(b.threadConn, j.Event.RemoteAddr)
	}
	for _, p := range strings.Fields(j.Event.Metadata["took"]) {
		b.threadTook(time.Now(), j.Event.SourceIp, j.Event.Metadata["owner"], p, "")
	}
}

// threadTook: ip was shown the password of place. Call with b.mu held.
func (b *brain) threadTook(at time.Time, ip, owner, place, what string) {
	if ip = clean(ip); ip == "" || !slices.Contains(baitPlaces, place) || b.allowed(ip) || b.isSelf(ip) {
		return
	}
	if owner == "" {
		owner = ip
	}
	owner = baitVisitor(owner)
	b.threadDirty = true
	for _, x := range b.thread.Takes {
		if x.IP == ip && x.Owner == owner && x.Place == place {
			x.Last = at.Unix()
			return
		}
	}
	b.thread.Takes = append(b.thread.Takes, &threadTake{ip, owner, place, plain(what, 80), at.Unix(), at.Unix()})
	if len(b.thread.Takes) > 2*threadMax {
		b.thread.Takes = slices.Clone(b.thread.Takes[threadMax:])
	}
}

// threadBack finds who typed pw, and at which door. written is how the line has it.
func (b *brain) threadBack(seed, source, line, written, pw string) {
	u := threadUse{Place: baitPlace(seed, pw), N: 1}
	conn := "" // of a login to the shell, which says later whether it got in
	switch source {
	case "shell":
		var j threadShellLine
		if json.Unmarshal([]byte(line), &j) != nil {
			return
		}
		e := j.Event
		u.IP = e.SourceIp
		switch {
		case strings.Contains(e.Password, written):
			u.Door, u.User, conn = strings.ToLower(e.Protocol), e.User, e.RemoteAddr
		case strings.Contains(e.Command, written):
			u.Door = "shell"
		default:
			return // it is only being shown
		}
	case "lures":
		var e struct{ Trap, IP, Action, Detail string }
		if json.Unmarshal([]byte(line), &e) != nil || !strings.Contains(e.Detail, written) {
			return
		}
		u.IP, u.Door = e.IP, e.Trap
		if e.Action == "login" {
			u.User = strings.TrimRight(e.Detail[:strings.Index(e.Detail, written)], " /:")
			switch e.Trap {
			case "smtp", "pop3", "imap", "ftp", "btc":
				u.In = !strings.HasSuffix(e.Detail, ", refused)")
			}
		}
	case "gopot":
		var e gopotLine
		if json.Unmarshal([]byte(line), &e) != nil {
			return
		}
		u.IP, u.Door = cmp.Or(e.SrcIP, e.IP, e.RemoteIP), "web"
		if e.Command == "auth_user" {
			u.Door, u.User, u.In = "ftp", e.User, true // go-pot lets everybody in
		}
	case "galah":
		var e galahLine
		if json.Unmarshal([]byte(line), &e) != nil {
			return
		}
		u.IP, u.Door = e.SrcIP, "web"
	default:
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if u.IP = clean(u.IP); u.IP == "" || b.allowed(u.IP) || b.isSelf(u.IP) {
		return
	}
	u.User = plain(u.User, 40)
	u.Owner = baitOwner(seed, pw, b.threadVisitors())
	if u.Owner != "" {
		u.Owner = baitVisitor(u.Owner)
	}
	if u.Door == "shell" && (u.Owner == baitVisitor(u.IP) || slices.ContainsFunc(b.thread.Takes, func(x *threadTake) bool { return x.IP == u.IP && x.Owner == u.Owner })) {
		return // read and typed on the same fake machine: it never left
	}
	x := b.threadUsed(time.Now(), u)
	if conn != "" {
		if b.threadConn == nil || len(b.threadConn) >= 1000 {
			b.threadConn = map[string]*threadUse{}
		}
		b.threadConn[conn] = x
	}
}

// threadVisitors: the latest first, ours at hand before the others.
func (b *brain) threadVisitors() []string {
	at := map[string]int64{}
	add := func(ip string, t int64) {
		if ip != "" {
			ip = baitVisitor(ip)
			at[ip] = max(at[ip], t)
		}
	}
	if b.city != nil {
		for ip, h := range b.city.Homes {
			add(ip, h.Last)
		}
	}
	for ip, p := range b.S.Profiles {
		if t, err := time.Parse(time.RFC3339, p.Last); err == nil {
			add(ip, t.Unix())
		}
	}
	known := []string{}
	for _, x := range b.thread.Takes {
		if !slices.Contains(known, x.Owner) {
			known = append(known, x.Owner)
		}
	}
	all := make([]string, 0, len(at))
	for ip := range at {
		all = append(all, ip)
	}
	slices.SortFunc(all, func(x, y string) int { return cmp.Or(cmp.Compare(at[y], at[x]), cmp.Compare(x, y)) })
	return append(known, all[:min(len(all), threadVisitors)]...)
}

// threadUsed files a use, and tells the private page the first time. Call with b.mu held.
func (b *brain) threadUsed(at time.Time, u threadUse) *threadUse {
	b.threadDirty = true
	for _, x := range b.thread.Uses {
		if x.IP == u.IP && x.Owner == u.Owner && x.Place == u.Place && x.Door == u.Door {
			x.Last, x.In = at.Unix(), x.In || u.In
			if u.User != "" {
				x.User = u.User
			}
			x.N++
			return x
		}
	}
	u.At, u.Last = at.Unix(), at.Unix()
	b.thread.Uses = append(b.thread.Uses, &u)
	if len(b.thread.Uses) > 2*threadMax {
		b.thread.Uses = slices.Clone(b.thread.Uses[threadMax:])
	}
	g := b.game()
	g.Returns++
	from := b.from(cond(u.Door == "shell", "ssh", u.Door), "bait_password")
	b.eventK(2, u.IP, b.threadSays(&u), "thread")
	from()
	b.addXP("lures", threadXP)
	b.broadcast("toast", map[string]any{"kind": "heist", "title": "A bait password came back", "text": "Tried on " + threadDoor(u.Door), "xp": threadXP}, nil)
	b.checkAchievements()
	b.gameDirty = true
	return &u
}

func (b *brain) threadSays(u *threadUse) string {
	who := "a password found by an earlier visitor"
	switch {
	case u.Owner == baitVisitor(u.IP):
		who = "the password it had found"
	case u.Owner != "":
		who = "a password given to " + b.threadAddr(u.Owner)
	}
	return "used " + who + " (" + threadPlace(u.Place, "") + ") on " + threadDoor(u.Door)
}

// ---------- the card ----------

var threadPlaces = map[string]string{
	"web": "a web or FTP file", "bank": "bank_credentials.txt in the fake shell", "mysql": "/root/.my.cnf in the fake shell",
	"btc": "bitcoin.conf in the fake shell", "ps": "the process list of the fake shell", "app": "/srv/app/.env in the fake shell",
	"es": "the fake Elasticsearch", "docker": "the fake Docker container list", "nas": "the mail on nas-01",
}

func threadPlace(place, what string) string {
	if place == "web" && what != "" {
		if f, ok := strings.CutPrefix(what, "ftp "); ok {
			return f + " over FTP"
		}
		return what
	}
	return cmp.Or(threadPlaces[place], place)
}

func threadDoor(d string) string {
	return cmp.Or(map[string]string{"smtp": "mail (SMTP)", "pop3": "mail (POP3)", "imap": "mail (IMAP)", "ftp": "FTP", "ssh": "SSH", "telnet": "Telnet",
		"btc": "the fake Bitcoin node", "wp": "the fake WordPress", "weblogic": "the fake WebLogic", "shell": "the fake shell", "web": "a web page"}[d], d)
}

// threadAddr is an address to open for an owner, who may be a whole IPv6 network.
func (b *brain) threadAddr(owner string) string {
	if !strings.Contains(owner, "/") {
		return owner
	}
	for _, x := range b.thread.Takes {
		if baitVisitor(x.IP) == owner {
			return x.IP
		}
	}
	best, last := owner, int64(-1)
	if b.city != nil {
		for ip, h := range b.city.Homes {
			if h.Last > last && strings.Contains(ip, ":") && baitVisitor(ip) == owner {
				best, last = ip, h.Last
			}
		}
	}
	return best
}

type threadTookView struct {
	At   int64  `json:"at"`
	What string `json:"what"`
	From string `json:"from,omitempty"` // made for this other address
}

type threadUseView struct {
	At   int64  `json:"at"`
	IP   string `json:"ip"`
	Same bool   `json:"same"` // it used its own
	From string `json:"from,omitempty"`
	What string `json:"what"`
	Took int64  `json:"took,omitempty"` // when it was taken
	Door string `json:"door"`
	User string `json:"user,omitempty"`
	In   bool   `json:"in"`
	N    int    `json:"n"`
}

// threadOf is what a card says: what it found, what came back, and whose it used.
func (b *brain) threadOf(ip string) map[string]any {
	me := baitVisitor(ip)
	took, back, used := []threadTookView{}, []threadUseView{}, []threadUseView{}
	for _, x := range b.thread.Takes {
		if baitVisitor(x.IP) == me {
			v := threadTookView{At: x.At, What: threadPlace(x.Place, x.What)}
			if x.Owner != me {
				v.From = b.threadAddr(x.Owner)
			}
			took = append(took, v)
		}
	}
	for _, u := range b.thread.Uses {
		same := baitVisitor(u.IP) == u.Owner
		mine, by := u.Owner == me, baitVisitor(u.IP) == me
		if !mine && !by {
			continue
		}
		v := threadUseView{At: u.At, IP: u.IP, Same: same, What: threadPlace(u.Place, ""), Door: threadDoor(u.Door), User: u.User, In: u.In, N: u.N}
		if u.Owner != "" && !same {
			v.From = b.threadAddr(u.Owner)
		}
		for _, x := range b.thread.Takes {
			if u.Owner != "" && x.Owner == u.Owner && x.Place == u.Place && x.At <= u.At && (v.Took == 0 || x.At > v.Took) {
				v.Took, v.What = x.At, threadPlace(x.Place, x.What)
			}
		}
		if mine {
			back = append(back, v)
		} else {
			used = append(used, v)
		}
	}
	if len(took)+len(back)+len(used) == 0 {
		return nil
	}
	return map[string]any{"took": took[max(len(took)-8, 0):], "back": back[max(len(back)-8, 0):], "used": used[max(len(used)-8, 0):]}
}
