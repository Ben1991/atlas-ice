package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Black ICE: the wall around the city. Whoever is banned now stands outside it until the
// ban ends, the community list is the crowd behind them, and the wall ripples at the pace
// of the packets the firewall stops. On the private page only, a visitor in the fake shell
// that looks like an AI shows up behind the wall, and cracks it if it stays.

const (
	iceEvery      = 30 * time.Second // how often the count of stopped packets is read
	iceStoppedOld = 20 * time.Minute // sync.sh writes it every 5: older than this it says nothing
	iceBreach     = 5 * time.Minute  // an AI in the shell for this long cracks the wall
)

type blackIce struct {
	read    time.Time // when the file was last read
	at, n   int64     // the last count: when, and packets since the firewall rules were loaded
	rate    float64   // packets a minute between the last two counts, -1 when unknown
	last    string    // what the open pages were told
	lastPub string
	seeded  bool // the bans were compared with the list at least once
}

type iceAI struct {
	Since  int64 `json:"since"` // start of the session
	Breach bool  `json:"breach"`
}

type iceView struct {
	Community int      `json:"community"`
	Stopped   *float64 `json:"stopped,omitempty"` // packets a minute; missing: not known
	AI        *iceAI   `json:"ai,omitempty"`      // private page only
}

// iceCount takes a new reading of the packets stopped. The counter starts again from zero
// when the firewall rules are loaded again.
func (w *blackIce) iceCount(at, n int64) {
	if at <= w.at {
		return
	}
	if w.at > 0 {
		d := n - w.n
		if d < 0 {
			d = n
		}
		w.rate = float64(d) * 60 / float64(at-w.at)
	}
	w.at, w.n = at, n
}

func (w *blackIce) readStopped(path string, now time.Time) {
	if now.Sub(w.read) < iceEvery {
		return
	}
	w.read = now
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var at, n int64
	if c, _ := fmt.Sscan(string(raw), &at, &n); c == 2 && n >= 0 && at <= now.Unix()+60 {
		w.iceCount(at, n)
	}
}

// iceView must be called with b.mu held.
func (b *brain) iceView(public bool, now time.Time) iceView {
	v := iceView{Community: b.S.Community}
	if w := &b.ice; w.rate >= 0 && now.Sub(time.Unix(w.at, 0)) < iceStoppedOld {
		r := float64(int(w.rate*10+.5)) / 10
		v.Stopped = &r
	}
	if public { // whoever is in the shell must not learn that it was recognised
		return v
	}
	for _, s := range b.sessions {
		if s.aiop && !b.allowed(s.ip) && (v.AI == nil || s.start.Unix() < v.AI.Since) {
			v.AI = &iceAI{Since: s.start.Unix(), Breach: now.Sub(s.start) >= iceBreach}
		}
	}
	return v
}

// iceBans puts the buildings of the banned outside the wall, and brings them back when the
// ban ends. CrowdSec keeps the list: b.banned follows it. Call with b.mu held.
func (b *brain) iceBans(now time.Time) {
	if !b.started { // the list has not come yet: what was saved still holds
		return
	}
	for ip, h := range b.city.Homes {
		if b.banned[ip] == (h.Banned != 0) {
			continue
		}
		switch {
		case h.Banned != 0:
			h.Banned = 0
		case !b.ice.seeded: // banned while the brain was not looking
			h.Banned = h.Last
		default:
			h.Banned = now.Unix()
		}
		b.city.dirty = true
		if !b.allowed(ip) {
			b.broadcast("city", cityRow(ip, h, false), cityRow(ip, h, true))
		}
	}
	b.ice.seeded = true
}

// iceTick runs every second, and tells the open pages only what changed. Call with b.mu held.
func (b *brain) iceTick(now time.Time) {
	b.ice.readStopped(b.cfg.StoppedFile, now)
	b.iceBans(now)
	priv, pub := b.iceView(false, now), b.iceView(true, now)
	j, _ := json.Marshal(priv)
	p, _ := json.Marshal(pub)
	if string(j) != b.ice.last {
		b.ice.last = string(j)
		fanout(b.clients, "ice", priv)
	}
	if string(p) != b.ice.lastPub {
		b.ice.lastPub = string(p)
		fanout(b.publicClients, "ice", pub)
	}
}
