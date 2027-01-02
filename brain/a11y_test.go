package main

import (
	"regexp"
	"strings"
	"testing"
)

// Every page opens with a link that jumps over the menu to one <main>, and carries
// the same style for it.
func TestPagesShareTheSkipLink(t *testing.T) {
	style := regexp.MustCompile(`(?m)^\.skip-link\{.*\n\.skip-link:focus\{.*\nmain:focus\{outline:none\}.*$`)
	want := style.FindString(string(indexHTML))
	if want == "" {
		t.Fatal("index.html has no style for the skip link")
	}
	for name, b := range pagesWithMenu() {
		page := string(b)
		if style.FindString(page) != want {
			t.Errorf("%s has a different skip link: copy the block from index.html", name)
		}
		if !regexp.MustCompile(`<body[^>]*>\s*<a class="skip-link" href="#main-content">`).MatchString(page) {
			t.Errorf("%s: the skip link is not the first thing on the page", name)
		}
		if strings.Count(page, "<main") != 1 || !strings.Contains(page, `<main id="main-content" tabindex="-1">`) {
			t.Errorf("%s: no single <main> for the skip link to reach", name)
		}
		main := regexp.MustCompile(`(?s)<main.*</main>`).FindString(page)
		if strings.Contains(main, "<script") {
			t.Errorf("%s: the page's script sits inside <main>", name)
		}
	}
}

// The sections live in <main>: a selector that looks for them right under <body>
// finds nothing, and they stop appearing one after the other. (The "On this page" panel of
// Main is a <details> above <main>, so that one is still looked for under <body>.)
func TestSectionsAreFoundInsideMain(t *testing.T) {
	stale := regexp.MustCompile(`body ?> ?section`)
	for name, page := range pagesWithMenu() {
		if s := stale.Find(page); s != nil {
			t.Errorf("%s still looks for %q", name, s)
		}
	}
	for name, page := range map[string][]byte{"index.html": indexHTML, "charts.html": chartsHTML, "machine.html": machineHTML, "perimeter.html": perimeterHTML, "cover.html": coverHTML} {
		if !strings.Contains(string(page), "querySelectorAll('main>section.wrap") {
			t.Errorf("%s does not reveal its sections", name)
		}
	}
}

// The scene, the panel and the tape are laid out by their parent, which is <main>.
func TestBraindanceIsLaidOutByMain(t *testing.T) {
	page := string(braindanceHTML)
	if regexp.MustCompile(`(?m)^ ?body\{[^}]*grid-template-areas`).MatchString(page) {
		t.Error("<body> still places the scene and the panel, which are not its children")
	}
	for _, s := range []string{`"s p" "t t"`, `"s" "p" "t"`} {
		if !regexp.MustCompile(`(?m)^ ?main\{[^}]*` + regexp.QuoteMeta(s)).MatchString(page) {
			t.Errorf("<main> has no layout %s", s)
		}
	}
}

// The names of the countries belong to the scene: the cards open on top of them.
func TestCityCardsCoverTheLabels(t *testing.T) {
	page := string(cityHTML)
	for _, r := range []string{`canvas\{[^}]*`, `#labels\{[^}]*`} {
		if regexp.MustCompile(`(?m)^` + r + `z-index`).MatchString(page) {
			t.Errorf("%s has a z-index: it covers the cards, which have a lower one", r)
		}
	}
	if !strings.Contains(page, "#card,#tower,#alert{z-index:2}") {
		t.Error("the cards do not say they stay on top")
	}
}

// Thousands of buildings in a list are of no use to anyone, and new ones keep coming.
func TestCityPickerIsShortAndFresh(t *testing.T) {
	page := string(cityHTML)
	if strings.Contains(page, "of B.entries()") {
		t.Error("the list holds every building")
	}
	fn := regexp.MustCompile(`(?s)const fillPick=.*?\n`).FindString(page)
	if !strings.Contains(fn, "tallest(100)") {
		t.Errorf("the list is not the 100 tallest: %q", fn)
	}
	if !regexp.MustCompile(`(?s)function stats\(\)\{.*?fillPick\(\).*?\nconst head`).MatchString(page) {
		t.Error("the list is not refreshed with the rest of the numbers")
	}
}

// One stop for the Tab key for each list of events, and the arrows move inside it.
func TestEventListsAreOneTabStop(t *testing.T) {
	page := string(indexHTML)
	if strings.Contains(page, "d.setAttribute('role','button');d.tabIndex=0") {
		t.Error("every event is a stop of its own")
	}
	for _, s := range []string{"const rove=", "rove(feed)", "rove($('logList'))", "ArrowDown:", "ArrowUp:", "Home:", "End:"} {
		if !strings.Contains(page, s) {
			t.Errorf("missing %s", s)
		}
	}
	for _, id := range []string{"feed", "logList"} {
		if !regexp.MustCompile(`<div class="[^"]*" id="` + id + `" role="group" aria-label="[^"]+"`).MatchString(page) {
			t.Errorf("#%s has no name", id)
		}
	}
}

// The list of buildings makes the row of controls longer: where it would run over the
// title, the controls fold behind one button.
func TestCityControlsNeverCoverTheTitle(t *testing.T) {
	if !regexp.MustCompile(`@media \(max-width:960px\)\{[^\n]*\n #opt\{display:flex\}`).Match(cityHTML) {
		t.Error("the controls do not fold below 960 pixels")
	}
}

// The event a dossier was opened from may have left the feed in the meantime.
func TestClosingADossierKeepsTheFocus(t *testing.T) {
	fn := regexp.MustCompile(`const closeDossier=.*`).FindString(string(indexHTML))
	if !strings.Contains(fn, "dosBack.isConnected") || !strings.Contains(fn, "feed.querySelector") {
		t.Errorf("the focus is lost with the event: %s", fn)
	}
}

// Style rules and scripts that leaned on sections being children of the body.
func TestMainKeepsWhatLeanedOnTheBody(t *testing.T) {
	index, lab := string(indexHTML), string(labHTML)
	if strings.Contains(lab, "header+section.wrap") || !strings.Contains(lab, "main>section.wrap:first-child{padding-top:16px}") {
		t.Error("the first section of the Lab lost its padding")
	}
	if !strings.Contains(index, "body>details.wrap") {
		t.Error("the panel above main is left out of the entrance")
	}
	if strings.Index(index, `id="dos"`) < strings.Index(index, "</main>") {
		t.Error("the dossier is inside main: printing it prints a blank page")
	}
}

// On the public page an event opens nothing, so it must not be announced as a button.
func TestPublicPageIsKnownBeforeTheFirstEvents(t *testing.T) {
	s := string(indexHTML)
	known, first := strings.Index(s, "PUBLIC=!!st.public"), strings.Index(s, "[...(S.feed||[])].reverse().forEach(line)")
	if known < 0 || first < 0 || known > first {
		t.Error("the first events are drawn before the page knows it is public")
	}
}
