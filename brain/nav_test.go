package main

import (
	"regexp"
	"strings"
	"testing"
)

func pagesWithMenu() map[string][]byte {
	return map[string][]byte{"index.html": indexHTML, "charts.html": chartsHTML, "city.html": cityHTML, "machine.html": machineHTML,
		"perimeter.html": perimeterHTML, "cover.html": coverHTML, "lab": labHTML, "braindance": braindanceHTML}
}

var reMenu = regexp.MustCompile(`(?s)<nav class="decks".*?</nav>`)

// Each page carries its own copy of the menu: the same pages, in the same order,
// with the page you are on marked. Only the mark may differ.
func TestPagesShareTheSameMenu(t *testing.T) {
	const here = ` aria-current="page"`
	want := strings.Replace(reMenu.FindString(string(indexHTML)), here, "", 1)
	if want == "" {
		t.Fatal("index.html has no menu")
	}
	for name, page := range pagesWithMenu() {
		menu := reMenu.FindString(string(page))
		if strings.Replace(menu, here, "", 1) != want {
			t.Errorf("%s has a different menu: copy the block from index.html", name)
		}
		if !strings.Contains(menu, `href="`+name+`"`+here) {
			t.Errorf("%s does not mark itself in the menu", name)
		}
	}
}

// The public pages carry the menu too: what is private starts hidden there.
func TestMenuHidesPrivatePages(t *testing.T) {
	menu := reMenu.FindString(string(indexHTML))
	for _, p := range []string{"machine.html", "perimeter.html", "cover.html", "lab", "braindance"} {
		if !regexp.MustCompile(`<a id="\w+" href="` + regexp.QuoteMeta(p) + `" hidden>`).MatchString(menu) {
			t.Errorf("the link to %s does not start hidden", p)
		}
	}
}

// A filter left out of a keyframe drifts through the whole animation: the logo
// spent six seconds turning orange.
func TestLogoGlitchKeepsItsColor(t *testing.T) {
	for name, page := range pagesWithMenu() {
		for _, m := range regexp.MustCompile(`@keyframes gl\{.*`).FindAllString(string(page), -1) {
			if !strings.Contains(m, "0%,92%,100%{transform:none;filter:none}") || !strings.Contains(m, "95%{transform:translate(-2px,1px);filter:none}") {
				t.Errorf("%s: the logo changes color outside the glitch: %s", name, m)
			}
		}
	}
}

// A bar twice as tall is not twice as many on these charts: they say so.
func TestCompressedScalesAreExplained(t *testing.T) {
	for _, title := range []string{"Signal <em>scope", "Bait <em>matrix", "Kill <em>chain", "Specimen <em>spectrum"} {
		_, rest, ok := strings.Cut(string(chartsHTML), "<h2>"+title+"</em></h2>")
		if text, _, _ := strings.Cut(rest, "</div>"); !ok || !strings.Contains(text, "scale is compressed") {
			t.Errorf("%s: no word about the compressed scale", title)
		}
	}
}

// A script that looks up an element the page no longer has stops at that line
// and leaves the rest of the page empty.
func TestScriptsOnlyLookUpElementsThatExist(t *testing.T) {
	lookup := regexp.MustCompile(`\$\('([\w-]+)'\)`)
	for f, b := range pagesWithMenu() {
		for _, m := range lookup.FindAllSubmatch(b, -1) {
			id := string(m[1])
			if !regexp.MustCompile(`(id="|id='|id=|id:'|id=\\")` + id + `\b`).Match(b) {
				t.Errorf("%s: the script looks up #%s, which is not in the page", f, id)
			}
		}
	}
}
