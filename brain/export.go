package main

// The Export button of the full log: the events it shows, as one file. It works with the
// export for a SIEM (siem.go) on or off, and writes the same records.

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// each calls fn with every event that q asks for, newest first, until fn returns false.
// Unlike query it has no pages: it reads one day at a time.
func (h *history) each(q historyQuery, fn func(Event) bool) {
	for _, d := range h.days() {
		if q.Day != "" && d != q.Day {
			continue
		}
		lines := readLines(filepath.Join(h.dir, d+".jsonl"))
		for i := len(lines) - 1; i >= 0; i-- {
			var ev Event
			if json.Unmarshal(lines[i], &ev) == nil && q.match(ev) && !fn(ev) {
				return
			}
		}
	}
}

// csvSafe keeps a spreadsheet from running what an attacker typed as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var csvHeader = []string{"TimeGenerated", "Severity", "EventAction", "Decoy", "Message", "SourceIp", "SourceCountry", "DestinationPort", "Blocked", "Sensor", "SensorVersion"}

func (r siemFlat) csv() []string {
	port := ""
	if r.DestinationPort > 0 {
		port = strconv.Itoa(r.DestinationPort)
	}
	return []string{r.TimeGenerated, r.Severity, csvSafe(r.EventAction), csvSafe(r.Decoy), csvSafe(r.Message), r.SourceIp, csvSafe(r.SourceCountry),
		port, strconv.FormatBool(r.Blocked), csvSafe(r.Sensor), r.SensorVersion}
}

func (b *brain) exportAPI(w http.ResponseWriter, r *http.Request) {
	format, ext, ctype := r.URL.Query().Get("format"), "jsonl", "application/x-ndjson"
	switch format {
	case "csv":
		ext, ctype = "csv", "text/csv; charset=utf-8"
	case "sentinel", "ecs":
	default:
		http.Error(w, "format must be csv, sentinel or ecs", http.StatusBadRequest)
		return
	}
	w.Header().Set("content-type", ctype)
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("content-disposition", `attachment; filename="atlas-ice-`+format+"-"+time.Now().UTC().Format("2006-01-02-1504")+"."+ext+`"`)
	out := bufio.NewWriter(w)
	defer out.Flush()
	q := historyParams(r)
	q.Skip = b.selfCheck()
	if format != "csv" {
		b.hist.each(q, func(ev Event) bool {
			j, err := json.Marshal(siemRecord(ev, format, b.cfg.NodeName))
			if err != nil {
				return true
			}
			_, err = out.Write(append(j, '\n'))
			return err == nil && r.Context().Err() == nil
		})
		return
	}
	out.WriteString("\ufeff") // or Excel gets the accents wrong
	c := csv.NewWriter(out)
	defer c.Flush()
	c.Write(csvHeader)
	b.hist.each(q, func(ev Event) bool {
		return c.Write(siemRecord(ev, "sentinel", b.cfg.NodeName).(siemFlat).csv()) == nil && r.Context().Err() == nil
	})
}
