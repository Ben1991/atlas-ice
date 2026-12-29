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
