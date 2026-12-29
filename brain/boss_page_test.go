package main

import (
	"os"
	"regexp"
	"testing"
)

// A boss alert puts the class "boss" on the whole page for half a second, and
// the rows of the Boss fights box have the same class. A rule written for the
// rows must say so, or the alert lays the whole page out as one of them.
func TestBossRowsDoNotStyleThePage(t *testing.T) {
	page, err := os.ReadFile("public/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`classList\.add\('boss'\)`).Match(page) {
		t.Fatal("the page no longer marks a boss alert with the class boss: this test can go")
	}
	if m := regexp.MustCompile(`(?m)^\.boss\b.*$`).FindAll(page, -1); m != nil {
		t.Errorf("these rules also match body.boss: %q", m)
	}
}
