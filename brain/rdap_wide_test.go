package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func rdapSays(start, end, name string) string {
	return fmt.Sprintf(`{"startAddress":%q,"endAddress":%q,"name":%q,"country":"ID","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","abuse@registry.example"]]]}]}`, start, end, name)
}

// A registry that knows nothing answers with the whole Internet. Kept as a network,
// that answer becomes the owner of every other address.
func TestAnswersForTheWholeInternetAreRefused(t *testing.T) {
	defer func(f func(string) string, g time.Duration) { abusixLookup, rdapGap = f, g }(abusixLookup, rdapGap)
	rdapGap = 0
	for name, x := range map[string]struct {
		ip, start, end string
		kept           bool
	}{
		"all of IPv4":        {"185.220.101.4", "0.0.0.0", "255.255.255.255", false},
		"half of it":         {"185.220.101.4", "128.0.0.0", "255.255.255.255", false},
		"just over a /8":     {"185.220.101.4", "184.255.255.255", "185.255.255.255", false},
		"a /8 has one owner": {"185.220.101.4", "185.0.0.0", "185.255.255.255", true},
		"all of IPv6":        {"2a00:19e0:3005::1", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		"a registry's IPv6":  {"2a00:19e0:3005::1", "2a00::", "2a0f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		"a provider's IPv6":  {"2a00:19e0:3005::1", "2a00:19e0::", "2a00:19e0:ffff:ffff:ffff:ffff:ffff:ffff", true},
		"somebody else":      {"185.220.101.4", "9.9.9.0", "9.9.9.255", false},
	} {
		fakeRDAP(t, rdapSays(x.start, x.end, "SOME-NET"))
		abusixLookup = func(string) string { return "abuse@owner.example" }
		b := testBrain(t)
		ni := b.lookupNet(x.ip)
		if ni == nil {
			t.Fatalf("%s: nothing", name)
		}
		if x.kept && (ni.Name != "SOME-NET" || ni.Start != x.start) {
			t.Errorf("%s was refused: %+v", name, ni)
		}
		if !x.kept && (ni.Name != "" || ni.Country != "" || ni.Abuse != "abuse@owner.example" || ni.Start != x.ip || ni.End != x.ip || len(b.S.Nets) != 1) {
			t.Errorf("%s was kept: %+v", name, ni)
		}
		abusixLookup = func(string) string { return "" }
		if ni := testBrain(t).lookupNet(x.ip); !x.kept && ni != nil {
			t.Errorf("%s, and nobody else knows: %+v", name, ni)
		}
	}
}

// Networks lie inside networks: the owner is the closest one, every time.
func TestTheNarrowestNetworkOwnsTheAddress(t *testing.T) {
	b := testBrain(t)
	netAt(b, "45.0.0.0", "45.255.255.255", "US")
	netAt(b, "45.61.0.0", "45.61.255.255", "NL")
	netAt(b, "45.61.7.0", "45.61.7.255", "RO")
	netAt(b, "45.60.0.0", "45.62.255.255", "FR")
	a, _ := publicAddr("45.61.7.9")
	for i := 0; i < 50; i++ {
		if n := b.cachedNet(a); n == nil || n.Country != "RO" {
			t.Fatalf("%+v", n)
		}
	}
}

// What an older version saved goes away at the start, and so do the contacts copied from it.
func TestWrongOwnersAreRepairedAtTheStart(t *testing.T) {
	defer func(g time.Duration) { rdapGap = g }(rdapGap)
	rdapGap = 0
	b := testBrain(t)
	now := time.Now().UTC().Format(time.RFC3339)
	wrong := func(ip string) *urlHost {
		return &urlHost{IP: ip, Name: "IANA-BLOCK", Abuse: "abuse@idnic.net", At: now}
	}
	b.S.Nets = map[string]*NetInfo{
		"0.0.0.0-255.255.255.255":   {Start: "0.0.0.0", End: "255.255.255.255", Name: "IANA-BLOCK", Country: "ID", Abuse: "abuse@idnic.net", At: now},
		"182.0.0.0-182.15.255.255":  {Start: "182.0.0.0", End: "182.15.255.255", Name: "TELKOMSEL-ID", Country: "ID", Abuse: "abuse@idnic.net", At: now},
		"94.102.61.0-94.102.61.255": {Start: "94.102.61.0", End: "94.102.61.255", Name: "KNOWN-NET", Abuse: "abuse@known.example", At: now},
	}
	for ip, name := range map[string]string{"185.220.101.4": "IANA-BLOCK", "182.1.2.3": "TELKOMSEL-ID"} {
		p := b.profile(ip)
		p.NetName, p.AbuseContact, p.RDAPAt = name, "abuse@idnic.net", now
	}
	told := map[string]string{"host": now}
	b.S.URLInfo = map[string]*urlNote{
		"http://94.102.61.22/a":  {Seen: now, Host: wrong("94.102.61.22"), Told: told},
		"http://x.example.com/a": {Seen: now, Host: wrong("185.220.101.9")},
		"http://182.1.2.3/a":     {Seen: now, Host: &urlHost{IP: "182.1.2.3", Name: "TELKOMSEL-ID", Abuse: "abuse@idnic.net", At: now}},
	}
	writeJSON(filepath.Join(b.cfg.DataDir, "state.json"), b.S)
	b = newBrain(b.cfg)
	if len(b.S.Nets) != 2 || b.S.Nets["182.0.0.0-182.15.255.255"] == nil {
		t.Fatalf("%d networks", len(b.S.Nets))
	}
	if p := b.S.Profiles["185.220.101.4"]; p.NetName+p.AbuseContact+p.RDAPAt != "" {
		t.Errorf("%+v", p)
	}
	if p := b.S.Profiles["182.1.2.3"]; p.NetName != "TELKOMSEL-ID" || p.AbuseContact != "abuse@idnic.net" {
		t.Errorf("%+v", p)
	}
	host := func(u string) *urlHost { return b.downView(u, b.S.URLInfo[u], 1, time.Now()).Host }
	if h := host("http://94.102.61.22/a"); h == nil || h.Name != "KNOWN-NET" || h.Abuse != "abuse@known.example" {
		t.Errorf("not repaired from what is known: %+v", h)
	}
	if b.S.URLInfo["http://94.102.61.22/a"].Told["host"] != now {
		t.Error("the operator's own mark is gone")
	}
	if h := host("http://182.1.2.3/a"); h == nil || h.Name != "TELKOMSEL-ID" {
		t.Errorf("a good one was touched: %+v", h)
	}
	if h := host("http://x.example.com/a"); h != nil {
		t.Errorf("still shown: %+v", h)
	}
	// the registry is asked again by itself: by address, the name is not looked up
	fakeRDAP(t, rdapNet)
	defer func(f func(string) string) { abusixLookup = f }(abusixLookup)
	abusixLookup = func(string) string { return "abuse@m247.example" }
	for i := 0; i < 5; i++ {
		b.rdapTick()
	}
	if h := host("http://x.example.com/a"); h == nil || h.Name != "M247-EU" || h.Abuse != "abuse@m247.example" || h.IP != "185.220.101.9" {
		t.Errorf("not asked again: %+v", h)
	}
}

// While one record owned everybody, nobody else was looked up: this week's addresses
// without an owner are asked about after a start, after whoever is waiting.
func TestThisWeeksAddressesGetTheirOwner(t *testing.T) {
	defer func(g time.Duration, f func(string) string) { rdapGap, abusixLookup = g, f }(rdapGap, abusixLookup)
	rdapGap = 0
	abusixLookup = func(string) string { return "" }
	b := testBrain(t)
	for i := 0; i < 5; i++ {
		b.wk.IPs[fmt.Sprintf("185.220.10%d.4", i)] = true // four of them in one network
	}
	b.wk.IPs["10.0.0.4"], b.wk.IPs["45.61.0.12"] = true, true
	netAt(b, "45.61.0.0", "45.61.255.255", "NL")
	b.save()
	b = newBrain(b.cfg)
	hits := fakeRDAP(t, rdapNet)
	for i := 0; i < 20; i++ {
		b.rdapTick()
	}
	rows, missing := b.providers(b.wk.IPs)
	if len(rows) != 2 || rows[0].Org != "M247 Europe SRL" || rows[0].IPs != 4 || missing != 1 || *hits != 2 {
		t.Errorf("%+v, %d missing, %d questions", rows, missing, *hits)
	}
}
