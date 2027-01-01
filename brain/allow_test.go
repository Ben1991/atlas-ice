package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestAllowedNameSurvivesAFailedLookup(t *testing.T) {
	b := testBrain(t)
	var answer []net.IPAddr
	b.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		if answer == nil {
			return nil, errors.New("no answer")
		}
		return answer, nil
	}
	is := func(ip string) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.allowed(ip)
	}
	b.cfg.Allow = []string{"203.0.113.1", "home.example.net"}
	answer = []net.IPAddr{{IP: net.ParseIP("198.51.100.7")}}
	b.refreshAllow()
	answer = nil
	for range 2 {
		b.refreshAllow()
		if !is("198.51.100.7") || !is("203.0.113.1") {
			t.Fatal("a lookup without an answer must not take the protection away")
		}
	}
	answer = []net.IPAddr{{IP: net.ParseIP("198.51.100.8")}}
	b.refreshAllow()
	if is("198.51.100.7") || !is("198.51.100.8") {
		t.Fatal("a new answer replaces the old address")
	}
	answer, b.cfg.Allow = nil, []string{"203.0.113.1"}
	b.refreshAllow()
	if is("198.51.100.8") {
		t.Fatal("a name taken off the list keeps nothing")
	}
}

func TestAllowedIPsLeaveTheWeekAlone(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.cfg.Allow = []string{"9.9.9.9"}
	b.refreshAllow()
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"9.9.9.9","Status":"Start","ID":"a1","Command":"cat /etc/shadow","CommandOutput":"ok"}}`)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"9.9.9.9","Status":"Start","ID":"a2"}}`)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"9.9.9.9","Status":"Interaction","ID":"a2","Command":"uname -a","CommandOutput":"ok"}}`)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"9.9.9.9","Status":"End","ID":"a2"}}`)
	b.onTarpit("ACCEPT host=9.9.9.9 port=1234 fd=4 n=1/4096")
	b.onTarpit("CLOSE host=9.9.9.9 port=1234 fd=4 time=42.0 bytes=100")
	b.onLure(`{"trap":"redis","ip":"9.9.9.9","action":"connect","detail":""}`)
	b.onLure(`{"trap":"miss","ip":"9.9.9.9","action":"path","detail":"/mcp"}`)
	b.onShell(`{"event":{"Protocol":"MCP","SourceIp":"9.9.9.9","Command":"server-shell|{}"}}`)
	b.mu.Lock()
	w := b.wk
	if w.Sessions+w.Conns+len(w.IPs)+len(w.Cmds)+len(w.Misses)+len(w.IntentIPs)+len(w.SessionCmds) != 0 || w.Seconds != 0 || w.decoyHits() != 0 {
		t.Fatalf("an allowed IP (your own tests) must not count in the week: %+v", w)
	}
	if b.S.Profiles["9.9.9.9"] == nil {
		t.Fatal("it still shows on the dashboard, so you can watch your tests")
	}
	b.mu.Unlock()
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"8.8.4.4","Status":"Start","ID":"o1","Command":"cat /etc/shadow","CommandOutput":"ok"}}`)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wk.Sessions != 1 || len(b.wk.IntentIPs["syspass"]) != 1 {
		t.Fatalf("other IPs still count: %+v", b.wk)
	}
}

func TestReportSaysTarpitConnections(t *testing.T) {
	b := testBrain(t)
	b.onTarpit("ACCEPT host=7.7.7.7 port=1 fd=4 n=1/4096")
	b.mu.Lock()
	md := renderReport(b.wk, nil, Seen{}, nil, testMeta)
	b.mu.Unlock()
	if !strings.Contains(md, "| Tarpit connections | 1 |") || strings.Contains(md, "| Connections |") {
		t.Fatalf("summary row:\n%s", md)
	}
}

func TestWebMCPEventsReachTheBrain(t *testing.T) {
	b := testBrain(t)
	b.onLure(`{"trap":"mcp","ip":"7.7.7.7","action":"probe","detail":"tools/list"}`)
	b.onLure(`{"trap":"mcp","ip":"7.7.7.7","action":"call","detail":"wire-transfer|{\"iban\":\"X\"}"}`)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles["7.7.7.7"]
	if p == nil || !p.Tags["agent"] {
		t.Fatalf("a call on the web MCP makes a Rogue Agent: %+v", p)
	}
	feed := ""
	for _, e := range b.S.Feed {
		feed += e.Msg + "\n"
	}
	if !strings.Contains(feed, "looked for an MCP server (tools/list)") || !strings.Contains(feed, "AI agent called wire-transfer") {
		t.Fatalf("feed:\n%s", feed)
	}
	if b.wk.Traps["mcp"] == nil || b.wk.Traps["mcp"].Hits != 2 {
		t.Fatalf("mcp hits in the week: %+v", b.wk.Traps["mcp"])
	}
}
