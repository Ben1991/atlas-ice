package main

import (
	"fmt"
	"slices"
	"testing"
)

const testSeed = "0123456789abcdef-test"

func TestBaitPasswords(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range baitWords {
		if len(w) != 5 || seen[w] {
			t.Errorf("word %q", w)
		}
		seen[w] = true
	}
	if len(baitWords) != 256 || len(baitPlaces) > 10 {
		t.Fatalf("%d words, %d places", len(baitWords), len(baitPlaces))
	}
	all := map[string]string{}
	var ips []string
	for i := range 2000 {
		ips = append(ips, fmt.Sprintf("198.18.%d.%d", i/250, i%250))
	}
	for _, ip := range ips {
		for _, place := range baitPlaces {
			pw := baitPW(testSeed, ip, place)
			if !baitShaped(pw) || baitPlace(testSeed, pw) != place || pw != baitPW(testSeed, ip, place) {
				t.Fatalf("%s in %s: %q reads as %q", ip, place, pw, baitPlace(testSeed, pw))
			}
			if was := all[pw]; was != "" {
				t.Errorf("%q twice: %s and %s in %s", pw, was, ip, place)
			}
			all[pw] = ip
		}
	}
	pw := baitPW(testSeed, ips[7], "es")
	if got := baitOwner(testSeed, pw, ips); got != ips[7] {
		t.Errorf("owner %q", got)
	}
	if got := baitOwner(testSeed, pw, slices.Concat(ips[:7], ips[8:])); got != "" {
		t.Errorf("owner of an unknown visitor's password: %q", got)
	}
	if pw == baitPW("another-installation-seed", ips[7], "es") {
		t.Error("two installations share a password")
	}
	for _, x := range []string{"", "Spr1ngtime!2024", "Xxxxx!Yyyyy1234", pw + "1", "amber!cedar1234"} {
		if baitPlace(testSeed, x) != "" {
			t.Errorf("%q taken for ours", x)
		}
	}
	if baitPW("", ips[0], "web") != "" || baitPW(testSeed, ips[0], "nowhere") != "" || baitPlace("", pw) != "" {
		t.Error("a password without a seed or a place")
	}
	t.Setenv("BAIT_SEED", "short")
	if baitSeed() != "" {
		t.Error("a short seed counts")
	}
}

func TestBaitVisitor(t *testing.T) {
	for ip, want := range map[string]string{
		"198.51.100.7": "198.51.100.7", "::ffff:198.51.100.7": "198.51.100.7",
		"2001:db8:1:2:3::4": "2001:db8:1:2::/64", "2001:db8:1:2:ffff::9": "2001:db8:1:2::/64", "2001:db8:1:3::4": "2001:db8:1:3::/64",
	} {
		if got := baitVisitor(ip); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

func TestBaitOpens(t *testing.T) {
	ip := "198.51.100.7"
	for _, c := range []struct {
		place, door, user string
		ok                bool
	}{
		{"web", "mail", "billing_app", true}, {"web", "mail", "Billing@office.lan", true}, {"web", "mail", "root", false},
		{"web", "ssh", "billing_app", false}, {"ps", "ssh", "backup", true}, {"ps", "ssh", "root", false}, {"ps", "mail", "backup", false},
		{"bank", "mail", "accounting", true}, {"btc", "btc", "backup", true}, {"mysql", "ssh", "root", false},
	} {
		if got := baitOpens(testSeed, c.door, c.user, baitPW(testSeed, ip, c.place)); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
	if baitOpens(testSeed, "mail", "billing", "Spr1ngtime!2024") || baitOpens("", "mail", "billing", baitPW(testSeed, ip, "web")) {
		t.Error("something else opens")
	}
}
