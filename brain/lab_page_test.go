package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestLabPage(t *testing.T) {
	_, h := labAPIBrain(t)
	for _, p := range []string{"/lab", "/lab.html"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without a password: %d", p, w.Code)
		}
		if w := do(h, "GET", p, basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), "Who to tell") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	// scripts written by attackers are shown here: nothing may ever be read as HTML
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(`).Find(labHTML); m != nil {
		t.Errorf("lab.html uses %s", m)
	}
}

// The conversion lives on the server, where passwords are masked, and nowhere else.
// The page never links to, or loads, an address an attacker left.
func TestLabPageNeverOpensAnAddress(t *testing.T) {
	page := string(labHTML)
	for _, x := range []string{"atob(", "DecompressionStream", "s.source,", "href:", "window.open", "location.href"} {
		if strings.Contains(page, x) {
			t.Errorf("lab.html has %s", x)
		}
	}
	for _, x := range []string{"We never open these addresses ourselves", "not proof", "never by opening the address"} {
		if !strings.Contains(page, x) {
			t.Errorf("lab.html: no %q", x)
		}
	}
}

// Every state the brain can give has its words on the page.
func TestLabPageNamesEveryState(t *testing.T) {
	names := regexp.MustCompile(`const NAME=\{(.+)\};`).FindSubmatch(labHTML)
	if names == nil {
		t.Fatal("no names")
	}
	for _, x := range []string{"new", "wait", "known", "unsure", "covered", "old", "gone", "skip", "sent", "up", "down", "unknown", "filed"} {
		if !strings.Contains(string(names[1]), x+":'") {
			t.Errorf("no words for %q", x)
		}
	}
}

// The lab is private: its link starts hidden and only a private page shows it.
func TestLabLinkIsHiddenOnPublicPages(t *testing.T) {
	for name, page := range map[string][]byte{"index": indexHTML, "charts": chartsHTML} {
		if !regexp.MustCompile(`<a id="labLink" href="lab" hidden>`).Match(page) {
			t.Errorf("%s: no hidden link to the lab", name)
		}
	}
}

// Archiving a report changes only the operator's list, and the page says so.
func TestLabPageArchives(t *testing.T) {
	page := string(labHTML)
	for _, x := range []string{"mark(u,'file',true)", "mark(c.url,'file',false)", "has not been withdrawn", "c.typed||c.url", "Not a complete address"} {
		if !strings.Contains(page, x) {
			t.Errorf("lab.html: no %q", x)
		}
	}
}

// The page speaks plainly: three groups, what each service answered, no jargon.
func TestLabPagePlainWords(t *testing.T) {
	page := string(labHTML)
	for _, x := range []string{"Triple shot", "LOCKED ON", "Locked on", "FLATLINE", "Flatline", "In play", "in play", "'HIT'", "KNOWS IT", "drawKnown", "D.strains", "good hands", "Cannot tell what it is", "Missed"} {
		if strings.Contains(page, x) {
			t.Errorf("lab.html still says %q", x)
		}
	}
	for _, x := range []string{"To decide", "Waiting for an answer", "Closed", "Found nothing", "No answer yet", "pays no points"} {
		if !strings.Contains(page, x) {
			t.Errorf("lab.html: no %q", x)
		}
	}
	if m := regexp.MustCompile(`const NAME=\{(.+)\};`).FindStringSubmatch(page); m == nil || !strings.Contains(m[1], "back:'") {
		t.Error("no words for an address used again")
	}
	svc := regexp.MustCompile(`const SERVICE=\{(.+)\};`).FindStringSubmatch(page)
	if svc == nil {
		t.Fatal("no words for the services")
	}
	for _, s := range downSvcs {
		if !strings.Contains(svc[1], s.what+":") {
			t.Errorf("%s: no words for %q", s.host, s.what)
		}
	}
}
