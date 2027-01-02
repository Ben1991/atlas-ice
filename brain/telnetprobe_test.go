package main

import (
	"strings"
	"testing"
)

// A web request on the Telnet port is a knock, not a name and a password.
func TestARequestOnTelnetIsNotALogin(t *testing.T) {
	b := thrBrain(t)
	b.onShell(`{"event":{"Protocol":"TELNET","SourceIp":"198.51.100.9","RemoteAddr":"198.51.100.9:4000","DateTime":"2026-12-30T10:00:00Z","Status":"Stateless","Metadata":{"request":"GET /setup.cgi HTTP/1.1"}}}`)
	p := b.S.Profiles["198.51.100.9"]
	if p == nil || p.Logins != 0 || len(p.Passwords) != 0 || p.Tags["iot"] {
		t.Fatalf("%+v", p)
	}
	ev := b.S.Feed[len(b.S.Feed)-1]
	if ev.Msg != "sent something else to the Telnet port: GET /setup.cgi HTTP/1.1" && b.S.Feed[0].Msg != ev.Msg {
		t.Fatalf("%+v", b.S.Feed)
	}
	if ev = b.S.Feed[0]; ev.Decoy != "telnet" || ev.Action != "probe" || ev.Stage != 2 || !strings.HasPrefix(ev.Msg, "sent something else to the Telnet port: GET") {
		t.Fatalf("%+v", ev)
	}
	if cityDoors[cityDoorOf(ev.Msg)] != "Remote shell" {
		t.Error("the wrong door in ICE City")
	}
}
