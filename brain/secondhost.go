package main

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// The fake servers behind the first (nas-01, vault-01) and the fake firewall. What a visitor did
// there is not in the text of a command: the shell says it in the event's
// Metadata (patches 0018, 0019 and 0029).

// nasBanAfter is how many commands somebody who got onto another server may
// type before the ban that cuts a session short. The one at its end is the same
// for everybody.
const nasBanAfter = 200

const fwAllowedMax = 16 // addresses kept per attacker

var reShellHost = regexp.MustCompile(`^(?:(?:root|backup)@nas-01|ops@vault-01)$`)

// movedOn is what the feed says of whoever gets onto a floor (floors.go).
var movedOn = []string{"", "moved on to the second fake server (nas-01)", "moved on to the third fake server (vault-01)"}

// shellHost is user@host when a command was typed on a server behind the first.
func shellHost(s string) string {
	if reShellHost.MatchString(s) {
		return s
	}
	return ""
}

// onSecondHost: this IP got onto one of them, in a session still open or with one-off
// commands. Call with b.mu held.
func (b *brain) onSecondHost(ip string) bool {
	for _, s := range b.sessions {
		if s.ip == ip && s.nas {
			return true
		}
	}
	d := b.direct[ip]
	return d != nil && d.nas
}

// banAfter is the number of commands that gets this IP banned mid-session. Call
// with b.mu held.
func (b *brain) banAfter(ip string) int {
	if b.onSecondHost(ip) {
		return max(nasBanAfter, b.cfg.BanAfterCmds)
	}
	return b.cfg.BanAfterCmds
}

// shellFacts books what the shell reported beside a command. Call with b.mu held.
func (b *brain) shellFacts(ip string, m map[string]string) {
	if len(m) == 0 {
		return
	}
	p, g := b.profile(ip), b.game()
	now := time.Now().UTC().Format(time.RFC3339)
	switch n := floorOf("@" + m["reached"]); {
	case n == 2:
		b.floorSeen(ip, n, time.Now())
		if !p.SecondHost {
			p.SecondHost = true
			g.SecondHosts++
			p.beat(now, movedOn[1])
			b.event(2, ip, movedOn[1])
		}
	case n == 3: // told to the private page only: whoever reads the other would know where to go
		b.floorSeen(ip, n, time.Now())
		if !p.ThirdHost {
			p.ThirdHost = true
			g.ThirdHosts++
			b.eventK(2, ip, movedOn[2], "floor")
		}
	}
	for _, a := range strings.Fields(m["fw_allow"]) {
		if x, err := netip.ParseAddr(a); err == nil && a != ip {
			n := len(p.FwAllowed)
			if p.FwAllowed = addUnique(p.FwAllowed, x.String(), fwAllowedMax); len(p.FwAllowed) > n {
				p.beat(now, "let "+x.String()+" in through the fake firewall")
			}
		}
	}
	if m["fw_locked"] != "" {
		if !p.FwLocked {
			p.FwLocked = true
			g.Lockouts++
			b.event(2, ip, "closed the fake firewall to everyone else")
		}
		p.beat(now, "closed port 22 of the fake firewall to everyone else")
	}
	b.gameDirty, b.bestiaryDirty = true, true
	b.checkAchievements()
}
