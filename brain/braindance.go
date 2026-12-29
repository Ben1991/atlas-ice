package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Braindance: the visits to the fake shell kept as tapes that the page plays back as a
// walk through a room, one place for each thing a command looked at. Private only: it
// says which of our files are bait. Plain rules, no LLM.

const (
	tapeMax   = 20  // tapes kept
	tapeSteps = 80  // commands kept per tape, from the first one
	tapeCmd   = 400 // bytes of a command
	tapeOut   = 300 // bytes of an answer
	fullCmd   = 2000
)

type Tape struct {
	ID      string     `json:"id"` // the same script keeps the same id
	IP      string     `json:"ip"`
	Country string     `json:"country,omitempty"`
	Start   string     `json:"start"`
	Secs    int        `json:"secs"`
	Total   int        `json:"total"`         // commands typed, also those not kept
	Seen    int        `json:"seen"`          // visits that typed the same commands
	Est     bool       `json:"est,omitempty"` // the time of each command was not saved
	Boss    bool       `json:"boss,omitempty"`
	OneOff  bool       `json:"oneOff,omitempty"`
	Steps   []TapeStep `json:"steps"`
}

type TapeStep struct {
	Ms    int64      `json:"ms"` // since the first command
	Cmd   string     `json:"cmd"`
	Out   string     `json:"out,omitempty"`
	Lines int        `json:"lines"`          // of the whole answer
	More  bool       `json:"more,omitempty"` // Out is not all of it
	Miss  bool       `json:"miss,omitempty"` // the answer was only errors
	Host  string     `json:"host,omitempty"`
	Ice   string     `json:"ice,omitempty"`
	Spots []TapeSpot `json:"spots"`
}

// TapeSpot is one place a command went to. Found is the line of the answer that gave it
// away, Open whether the command reads the thing or only checks that it is there.
type TapeSpot struct {
	Place string `json:"p"`
	Bait  bool   `json:"bait,omitempty"`
	Found string `json:"found,omitempty"`
	Open  bool   `json:"open,omitempty"`
}

type tapePlace struct {
	ID   string
	Bait bool // something we planted
	Re   *regexp.Regexp
}

func intentRe(id string) string {
	for _, d := range intents {
		if d.ID == id {
			return d.Re.String()
		}
	}
	panic("no intent " + id)
}

// The room. A command that matches none goes to the desk.
var tapePlaces = []tapePlace{
	{"modem", true, regexp.MustCompile(`(?i)ttyGSM|ttyUSB-mod|\bsmsd\b|/sms\b|qmux|simman|/dev/modem|gammu`)},
	{"tele", true, regexp.MustCompile(`(?i)TelegramDesktop|\btdata\b|D877F783D5D3EF8C`)},
	{"keys", true, regexp.MustCompile(intentRe("aikeys") + "|" + intentRe("dbcreds") + "|" + intentRe("syspass") + `|(?i:\bseed.?phrase|\.env\b)`)},
	{"files", true, regexp.MustCompile(intentRe("data") + `|(?i:/srv/|\.(xlsx|sql|bak)\b)`)},
	{"router", false, regexp.MustCompile(`(?i)^\s*/(ip|system|interface|user|tool|export)\b|/bin/busybox|\bbusybox\b|^\s*(enable|system|shell|linuxshell)\s*$`)},
	{"boot", false, regexp.MustCompile(intentRe("persist"))},
	{"logs", false, regexp.MustCompile(intentRe("tracks") + `|(?i:\b(history|lastlog|last|wtmp)\b)`)},
	{"drop", false, regexp.MustCompile(intentRe("payload") + `|(?i:https?://|\b(tftp|ftpget|scp|sftp)\b)`)},
	{"proc", false, regexp.MustCompile(intentRe("miner") + `|(?i:\b(ps|top|htop|pgrep|pkill|kill|killall|pidof|systemctl|service|docker)\b|miner)`)},
	{"net", false, regexp.MustCompile(`(?i)\b(ifconfig|netstat|ss|arp|route|ping|nmap|iptables|nc|ncat)\b|\bip\s+(-\S+\s+)*(a|addr|r|route|n|neigh|l|link)\b|/etc/(hosts|resolv\.conf)\b`)},
	{"rack", false, regexp.MustCompile(`(?i)\b(uname|nproc|lscpu|lspci|free|df|uptime|hostname|whoami|id|w|who|lsb_release|dmidecode|nvidia-smi)\b|/proc/(cpuinfo|meminfo|version|uptime|loadavg)|/etc/(os-release|debian_version|issue)\b`)},
}

var (
	reTapeErr  = regexp.MustCompile(`(?i)no such file|cannot (access|open|stat)|not found|permission denied|is a directory|not a directory`)
	reTapeOpen = regexp.MustCompile(`^\s*(sudo\s+)?(cat|less|more|head|tail|cp|mv|tar|zip|gzip|base64|strings|scp|rsync|dd|od|xxd|hexdump|grep|awk|sed|vi|vim|nano|mysql|mysqldump|sqlite3)\b`)
	reTapeSeg  = regexp.MustCompile(`&&|\|\||[;|\n]`)
	reTapeSeq  = regexp.MustCompile(`&&|\|\||[;\n]`) // more than one command
	reTapeURL  = regexp.MustCompile(`(?i)\b(https?|ftp|tftp)://[^\s'"<>|;)]+`)
)

// tapeSpots says where in the room a command goes, in the order it names the things.
func tapeSpots(cmd, out string) []TapeSpot {
	type hit struct {
		at int
		s  TapeSpot
	}
	var good []string // the lines of the answer that are not errors
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && !reTapeErr.MatchString(l) {
			good = append(good, l)
		}
	}
	var hits []hit
	segs := reTapeSeg.Split(cmd, -1)
	for _, p := range tapePlaces {
		m := p.Re.FindStringIndex(cmd)
		if m == nil {
			continue
		}
		s := TapeSpot{Place: p.ID, Bait: p.Bait}
		for _, g := range segs {
			if reTapeOpen.MatchString(g) && p.Re.MatchString(g) {
				s.Open = true
			}
		}
		if p.Bait {
			for _, l := range good {
				if p.Re.MatchString(l) {
					s.Found = cut(l, 160)
					break
				}
			}
			// a file that was read does not repeat its own name in the answer
			if s.Found == "" && s.Open && len(good) > 0 && !reTapeSeq.MatchString(cmd) {
				s.Found = cut(good[0], 160)
			}
			s.Open = s.Open && s.Found != ""
		} else if p.ID == "drop" {
			s.Found = cut(reTapeURL.FindString(cmd), 160)
		}
		hits = append(hits, hit{m[0], s})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	spots := []TapeSpot{}
	for _, h := range hits {
		if len(spots) < 5 {
			spots = append(spots, h.s)
		}
	}
	if len(spots) == 0 {
		spots = append(spots, TapeSpot{Place: "desk"})
	}
	return spots
}

func tapeStep(c Cmd, full string) TapeStep {
	s := TapeStep{Cmd: cut(full, tapeCmd), Host: c.Host, Ice: c.Ice, Spots: tapeSpots(full, c.Out)}
	out := strings.TrimRight(c.Out, "\n")
	if out != "" {
		s.Lines = strings.Count(out, "\n") + 1
		s.Miss = true
		for _, l := range strings.Split(out, "\n") {
			if strings.TrimSpace(l) != "" && !reTapeErr.MatchString(l) {
				s.Miss = false
				break
			}
		}
	}
	s.Out = out
	if len(out) > tapeOut {
		s.Out = cutAtLine(out, tapeOut)
	}
	s.More = c.Trunc || len(s.Out) < len(out)
	return s
}

func newTape(ip, country string, start, end time.Time, cmds []Cmd) Tape {
	t := Tape{IP: ip, Country: country, Start: start.UTC().Format(time.RFC3339), Total: len(cmds), Seen: 1, Steps: []TapeStep{}}
	if len(cmds) > tapeSteps {
		cmds = cmds[:tapeSteps]
	}
	full := make([]string, len(cmds))
	sig := make([]string, len(cmds))
	for i, c := range cmds {
		if full[i] = c.full; full[i] == "" {
			full[i] = c.Cmd
		}
		sig[i] = c.Host + "$" + normCmd(full[i])
		if c.at.IsZero() {
			t.Est = true
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(sig, "\n")))
	t.ID = hex.EncodeToString(sum[:6])
	first := start
	if !t.Est && len(cmds) > 0 {
		first = cmds[0].at
	}
	t.Secs = max(0, int(end.Sub(first).Seconds()))
	for i, line := range maskSetPWLines(full) { // planted passwords stay masked, as in the dossier
		s := tapeStep(cmds[i], line)
		if t.Est {
			s.Ms = end.Sub(start).Milliseconds() * int64(i) / int64(len(cmds))
		} else {
			s.Ms = max(0, cmds[i].at.Sub(first).Milliseconds())
		}
		t.Steps = append(t.Steps, s)
	}
	return t
}

func (t Tape) baited() bool {
	for _, s := range t.Steps {
		for _, p := range s.Spots {
			if p.Bait && p.Found != "" {
				return true
			}
		}
	}
	return false
}

// keepTape stores a finished visit. Bots repeat the same script all day: the same
// commands replace their older tape and add to its count. Call with b.mu held.
func (b *brain) keepTape(t Tape) {
	if len(t.Steps) < 2 && !t.baited() {
		return
	}
	out := []Tape{t}
	for _, o := range b.S.Tapes {
		if o.ID == t.ID {
			out[0].Seen += o.Seen
			continue
		}
		out = append(out, o)
	}
	if len(out) > tapeMax { // the visits that found a bait outlive the others
		drop, dull := len(out)-1, 0
		for i, o := range out {
			if i > 0 && !o.baited() {
				if dull++; dull > tapeMax/2 {
					drop = i
				}
			}
		}
		out = append(out[:drop], out[drop+1:]...)
	}
	b.S.Tapes = out
}

// tapes lists what can be played, newest first: the tapes, and the boss fights and the
// last visit from before tapes existed, whose times are estimated. Call with b.mu held.
func (b *brain) tapes() []Tape {
	out := append([]Tape{}, b.S.Tapes...)
	have := map[string]bool{}
	for _, t := range out {
		have[t.ID], have[t.IP] = true, true
	}
	add := func(t Tape) {
		if len(t.Steps) > 0 && !have[t.ID] && !have[t.IP] {
			have[t.ID] = true
			out = append(out, t)
		}
	}
	if i := b.S.ReplayInfo; i != nil && len(b.S.Replay) > 1 {
		s, _ := time.Parse(time.RFC3339, i.Start)
		e, _ := time.Parse(time.RFC3339, i.End)
		t := newTape(b.S.ReplayIP, i.Country, s, e, b.S.Replay)
		t.Total = max(t.Total, i.Cmds)
		add(t)
	}
	for _, f := range b.S.Bosses {
		e, _ := time.Parse(time.RFC3339, f.Date)
		add(newTape(f.IP, f.Country, e.Add(-time.Duration(f.Secs)*time.Second), e, f.Cmds))
	}
	boss := map[string]bool{}
	for _, f := range b.S.Bosses {
		boss[f.IP] = true
	}
	for i := range out {
		out[i].Boss = boss[out[i].IP]
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start > out[j].Start })
	return out
}

// braindanceAPI lists the tapes, or with ?id= returns one with its commands.
func (b *brain) braindanceAPI(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	all := b.tapes()
	b.mu.Unlock()
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	if id := r.URL.Query().Get("id"); id != "" {
		for _, t := range all {
			if t.ID == id {
				json.NewEncoder(w).Encode(t)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"this tape is gone"}`))
		return
	}
	type row struct {
		Tape
		Steps int  `json:"steps"`
		Bait  bool `json:"bait"`
	}
	rows := []row{}
	for _, t := range all {
		rows = append(rows, row{t, len(t.Steps), t.baited()})
	}
	json.NewEncoder(w).Encode(map[string]any{"tapes": rows, "max": tapeMax})
}
