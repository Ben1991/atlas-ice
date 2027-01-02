package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestHeatmapTableDisclosure(t *testing.T) {
	page := string(chartsHTML)
	button := regexp.MustCompile("<button\\b[^>]*\\bid=\"heatTableToggle\"[^>]*>Show as table</button>").FindString(page)
	for _, attr := range []string{"type=\"button\"", "aria-expanded=\"false\"", "aria-controls=\"heatTableView\""} {
		if !strings.Contains(button, attr) {
			t.Errorf("heatmap disclosure button missing %s", attr)
		}
	}
	region := regexp.MustCompile("<div\\b[^>]*\\bid=\"heatTableView\"[^>]*>").FindString(page)
	for _, attr := range []string{"role=\"region\"", "tabindex=\"0\"", "aria-label=\"Weekly attack counts\""} {
		if !strings.Contains(region, attr) {
			t.Errorf("heatmap table region missing %s", attr)
		}
	}
	if !regexp.MustCompile("\\s+hidden(?:\\s|>)").MatchString(region) {
		t.Error("heatmap table must start hidden")
	}
	if !regexp.MustCompile("(?s)<table\\b[^>]*\\bid=\"heatTable\"[^>]*>\\s*<caption>[^<]+</caption>\\s*<thead>\\s*<tr>\\s*<th scope=\"col\">Day</th>\\s*</tr>\\s*</thead>\\s*<tbody></tbody>\\s*</table>").MatchString(page) {
		t.Error("heatmap view must include a native table with a caption and headings")
	}
}

func TestWaveTableDisclosure(t *testing.T) {
	page := string(chartsHTML)
	button := regexp.MustCompile("<button\\b[^>]*\\bid=\"waveTableToggle\"[^>]*>Show as table</button>").FindString(page)
	for _, attr := range []string{"type=\"button\"", "aria-expanded=\"false\"", "aria-controls=\"waveTableView\"", "aria-label=\"Show as table: Signal scope\""} {
		if !strings.Contains(button, attr) {
			t.Errorf("Signal scope disclosure button missing %s", attr)
		}
	}
	region := regexp.MustCompile("<div\\b[^>]*\\bid=\"waveTableView\"[^>]*>").FindString(page)
	for _, attr := range []string{"role=\"region\"", "tabindex=\"0\"", "aria-label=\"Attacks over the last 7 days\""} {
		if !strings.Contains(region, attr) {
			t.Errorf("Signal scope table region missing %s", attr)
		}
	}
	if !regexp.MustCompile("\\s+hidden(?:\\s|>)").MatchString(region) {
		t.Error("Signal scope table must start hidden")
	}
	table := regexp.MustCompile("(?s)<table\\b[^>]*\\bid=\"waveTable\"[^>]*>.*?</table>").FindString(page)
	if !regexp.MustCompile("(?s)<caption>[^<]+</caption>").MatchString(table) {
		t.Error("Signal scope table missing caption")
	}
	for _, header := range []string{"Hour ending", "Attacks", "On a decoy", "Share on a decoy", "Banned"} {
		if !strings.Contains(table, "<th scope=\"col\">"+header+"</th>") {
			t.Errorf("Signal scope table missing column header %s", header)
		}
	}
	if !strings.Contains(table, "<tbody></tbody>") {
		t.Error("Signal scope table missing body")
	}
}
