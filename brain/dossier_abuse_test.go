package main

import (
	"regexp"
	"strings"
	"testing"
)

// The dossier can report an address; it also has to let the operator read what
// AbuseIPDB already knows about it. That is a plain link: no key, no request
// from this page, nothing opened by itself.
func TestDossierLinksToTheAbuseIPDBPage(t *testing.T) {
	page := string(indexHTML)
	for _, s := range []string{
		"https://www.abuseipdb.com/check/",
		"encodeURIComponent(ip)",
		`target="_blank"`,
		`rel="noopener noreferrer"`,
		"${abuseLink(d.ip)}",
	} {
		if !strings.Contains(page, s) {
			t.Errorf("index.html: no %q", s)
		}
	}
}

// The Report section is hidden for an address that never touched a trap, and that
// is where the link helps most: it goes next to the address, in the heading.
func TestAbuseIPDBLinkShowsForEveryAddress(t *testing.T) {
	page := string(indexHTML)
	if n := strings.Count(page, "${abuseLink(d.ip)}"); n != 1 {
		t.Fatalf("the dossier builds the link %d times, want 1", n)
	}
	if !strings.Contains(page, `<span class="mono">${esc(d.ip)}</span> ${abuseLink(d.ip)}</div>`) {
		t.Error("the link is not next to the address in the heading of the dossier")
	}
}

// The public page must not show an address, so the link is built for the
// private dashboard only.
func TestAbuseIPDBLinkOnlyOnThePrivateDashboard(t *testing.T) {
	page := string(indexHTML)
	if !regexp.MustCompile("const abuseLink=ip=>PUBLIC\\?'':`").MatchString(page) {
		t.Error("abuseLink is not restricted to the private dashboard")
	}
	// The address goes through the link as a path segment, never as markup.
	if regexp.MustCompile("abuseLink=[^`]*\\$\\{ip\\}").MatchString(page) {
		t.Error("abuseLink builds its href from the raw address")
	}
}
