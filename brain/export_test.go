package main

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func exportBrain(t *testing.T) (*brain, func(path, auth string) (int, string, string)) {
	t.Helper()
	b, h := routeBrain(t, "")
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -3).Format(time.RFC3339)
	b.hist.add(Event{T: old, IP: "198.51.100.7", Stage: 3, Msg: banMsg, CC: "US", Country: "United States"}) // from before the separate fields
	b.hist.add(Event{T: now.Format(time.RFC3339), IP: "198.51.100.8", Stage: 2, Msg: "=HYPERLINK(\"http://203.0.113.5\")", Decoy: "ssh", Action: "command", Port: 22, CC: "IT", Country: "Italy"})
	b.hist.add(Event{T: now.Format(time.RFC3339), IP: "198.51.100.9", Stage: 2, Msg: "wiped the Redis", Decoy: "redis", Action: "flush", Port: 6379, CC: "??", Country: "Unknown"})
	return b, func(path, auth string) (int, string, string) {
		w := do(h, "GET", path, auth)
		return w.Code, w.Body.String(), w.Header().Get("content-disposition")
	}
}

func TestExportCSV(t *testing.T) {
	_, get := exportBrain(t)
	code, body, name := get("/api/history/export?format=csv", basicPW)
	if code != 200 || !strings.Contains(name, "attachment") || !strings.Contains(name, ".csv") {
		t.Fatalf("%d %q", code, name)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("%v %v", err, rows)
	}
	if rows[0][0] != "TimeGenerated" || rows[1][5] != "198.51.100.9" {
		t.Errorf("want a header, then the newest first: %v", rows[:2])
	}
	if !strings.HasPrefix(rows[2][4], "'=") {
		t.Errorf("a spreadsheet would run this: %q", rows[2][4])
	}
	if rows[3][2] != "ban" || rows[3][8] != "true" {
		t.Errorf("an old ban is still a ban: %v", rows[3])
	}
}

func TestExportFollowsTheFilters(t *testing.T) {
	_, get := exportBrain(t)
	for q, want := range map[string]int{"&q=redis": 1, "&stage=3": 1, "&day=" + time.Now().UTC().Format("2006-01-02"): 2, "&q=nothing": 0} {
		_, body, _ := get("/api/history/export?format=sentinel"+q, basicPW)
		if n := strings.Count(body, "\n"); n != want {
			t.Errorf("%s: %d lines, want %d", q, n, want)
		}
	}
}

func TestExportJSON(t *testing.T) {
	_, get := exportBrain(t)
	for format, key := range map[string]string{"sentinel": "SourceIp", "ecs": "source"} {
		_, body, _ := get("/api/history/export?q=redis&format="+format, basicPW)
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) != nil || m[key] == nil {
			t.Errorf("%s: %q", format, body)
		}
	}
}

func TestExportIsPrivate(t *testing.T) {
	b, get := exportBrain(t)
	b.cfg.Public = true
	if code, _, _ := get("/api/history/export?format=csv", ""); code != 401 {
		t.Errorf("no password: %d", code)
	}
	if code, body, _ := get("/public/api/history/export?format=csv", ""); code == 200 || strings.Contains(body, "198.51.100") {
		t.Errorf("the public page exports: %d", code)
	}
	if code, _, _ := get("/api/history/export?format=xls", basicPW); code != 400 {
		t.Errorf("unknown format: %d", code)
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\t=1": "'\t=1", "$ id": "$ id", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
