package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func esRows(t *testing.T, path string) []map[string]any {
	t.Helper()
	rec := esDo(t, "GET", path)
	if ct := rec.Header().Get("Content-Type"); rec.Code != 200 || ct != "application/json; charset=UTF-8" {
		t.Errorf("%s: %d %q", path, rec.Code, ct)
	}
	var l []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil || l == nil {
		t.Fatalf("%s: %v, %q", path, err, rec.Body.String())
	}
	return l
}

// Dump tools ask for the lists as JSON: same rows as the table, every value a string.
func TestESCatAnswersJSON(t *testing.T) {
	rows := esRows(t, "/_cat/indices?format=json")
	lines := strings.Split(strings.TrimSpace(esDo(t, "GET", "/_cat/indices").Body.String()), "\n")
	if len(rows) != len(lines) {
		t.Fatalf("%d rows, %d lines", len(rows), len(lines))
	}
	head := []string{"health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"}
	for i, l := range lines {
		for k, v := range strings.Fields(l) {
			if rows[i][head[k]] != v {
				t.Errorf("row %d %s: %v in JSON, %q in the table", i, head[k], rows[i][head[k]], v)
			}
		}
		if len(rows[i]) != len(head) {
			t.Errorf("row %d: %v", i, rows[i])
		}
	}
	body := esDo(t, "GET", "/_cat/indices?format=json&v").Body.String()
	if !strings.HasPrefix(body, `[{"health":"yellow","status":"open","index":"customers","uuid":"`) {
		t.Errorf("columns in the order of the table: %s", body)
	}
	if r := esRows(t, "/_cat/health?format=json"); len(r) != 1 || r[0]["status"] != "yellow" || r[0]["cluster"] != "office-cluster" {
		t.Errorf("health: %v", r)
	}
	if r := esRows(t, "/_cat/count/customers?format=json"); len(r) != 1 || r[0]["count"] != "48211" {
		t.Errorf("count: %v", r)
	}
	if r := esRows(t, "/_cat/nodes?format=json"); len(r) != 1 || r[0]["ip"] != MachineLANIP || r[0]["name"] != MachineHostname || r[0]["master"] != "*" {
		t.Errorf("nodes: %v", r)
	}
	if r := esRows(t, "/_cat/aliases?format=json"); len(r) != 0 {
		t.Errorf("aliases: %v", r)
	}
	r := esRows(t, "/_cat/shards?format=json")
	if len(r) != 6 || r[0]["docs"] != "48211" {
		t.Fatalf("shards: %v", r)
	}
	if v, ok := r[1]["node"]; !ok || v != nil || r[1]["state"] != "UNASSIGNED" {
		t.Errorf("an unassigned shard has no node: %v", r[1])
	}
}

// The Accept header asks for JSON too; anything else keeps the table.
func TestESCatJSONByHeader(t *testing.T) {
	ask := func(accept string) string {
		req := httptest.NewRequest("GET", "/_cat/indices", nil)
		req.RemoteAddr = "203.0.113.7:4444"
		req.Header.Set("Accept", accept)
		rec := httptest.NewRecorder()
		elastic(rec, req)
		return rec.Body.String()
	}
	if b := ask("application/json"); !strings.HasPrefix(b, "[{") {
		t.Errorf("%q", b)
	}
	for _, a := range []string{"*/*", "", "text/plain", "text/html,application/xhtml+xml,*/*;q=0.8"} {
		if b := ask(a); !strings.HasPrefix(b, "yellow open") {
			t.Errorf("Accept %q: %q", a, b)
		}
	}
	if b := esDo(t, "GET", "/_cat/indices?v").Body.String(); !strings.HasPrefix(b, "health status index") {
		t.Errorf("?v has a header row: %q", b)
	}
	rec := esDo(t, "GET", "/_cat/count/nope?format=json")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "index_not_found_exception") {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}

type esErr struct {
	Status int
	Error  struct {
		Type, Reason string
		RootCause    []struct{ Type, Reason string } `json:"root_cause"`
		CausedBy     struct{ Type, Reason string }   `json:"caused_by"`
	}
}

func esFail(t *testing.T, method, path, body string) esErr {
	t.Helper()
	rec := esBody(t, method, path, body)
	var e esErr
	if err := json.Unmarshal(rec.Body.Bytes(), &e); rec.Code != 400 || e.Status != 400 || err != nil || len(e.Error.RootCause) != 1 {
		t.Fatalf("%s %s %q: %d %s", method, path, body, rec.Code, rec.Body.String())
	}
	return e
}

// A body that is not JSON is refused with the parser's own words.
func TestESRefusesBrokenJSON(t *testing.T) {
	src := "\n at [Source: (org.elasticsearch.common.bytes.AbstractBytesReference$MarkSupportingStreamInputWrapper); line: "
	value := "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
	for _, c := range []struct{ body, kind, reason string }{
		{`{"query":`, "json_e_o_f_exception", "Unexpected end-of-input within/between Object entries" + src + "1, column: 10]"},
		{`{"query":{}`, "json_e_o_f_exception", "Unexpected end-of-input: expected close marker for Object (start marker at [Source: (org.elasticsearch.common.bytes.AbstractBytesReference$MarkSupportingStreamInputWrapper); line: 1, column: 1])" + src + "1, column: 12]"},
		{"{\"size\":1,\n \"from\":}", "json_parse_exception", "Unexpected character ('}' (code 125)): " + value + src + "2, column: 10]"},
		{`{query:1}`, "json_parse_exception", "Unexpected character ('q' (code 113)): was expecting double-quote to start field name" + src + "1, column: 3]"},
		{`{"size" 1}`, "json_parse_exception", "Unexpected character ('1' (code 49)): was expecting a colon to separate field name and value" + src + "1, column: 10]"},
		{`{"size":1 "from":2}`, "json_parse_exception", "Unexpected character ('\"' (code 34)): was expecting comma to separate Object entries" + src + "1, column: 12]"},
		{`{"size":abc}`, "json_parse_exception", "Unrecognized token 'abc': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')" + src + "1, column: 12]"},
	} {
		for _, p := range []string{"/_search", "/customers/_search", "/nope/_search", "/_count"} {
			e := esFail(t, "POST", p, c.body)
			if e.Error.Type != c.kind || e.Error.Reason != c.reason || e.Error.RootCause[0].Reason != c.reason {
				t.Errorf("%s %s:\n%s %q\nwant\n%s %q", p, c.body, e.Error.Type, e.Error.Reason, c.kind, c.reason)
			}
		}
	}
}

// A broken document is not stored and a broken index not made, but what was sent is in the log.
func TestESRefusesBrokenWrites(t *testing.T) {
	logs := captureLog(t)
	if e := esFail(t, "PUT", "/read_me/_doc/1", `{"message":"send 0.01 BTC to get your data back"`); e.Error.Type != "mapper_parsing_exception" || e.Error.Reason != "failed to parse" || e.Error.CausedBy.Type != "json_e_o_f_exception" {
		t.Errorf("document: %+v", e)
	}
	if e := esFail(t, "PUT", "/shop", `{"settings":`); e.Error.Type != "parse_exception" || e.Error.Reason != "Failed to parse content to map" || e.Error.CausedBy.Type != "json_e_o_f_exception" {
		t.Errorf("index: %+v", e)
	}
	out := logs()
	for _, want := range []string{`"action":"ransom"`, `"action":"write","detail":"/shop"`} {
		if !strings.Contains(out, want) {
			t.Errorf("want %s in %s", want, out)
		}
	}
}

// What a real one takes is taken: no body, blanks, comments, line-by-line bulk, other formats, a cut-off reading.
func TestESStillTakesGoodBodies(t *testing.T) {
	for _, c := range [][3]string{
		{"POST", "/_search", ""}, {"POST", "/_search", " \n"}, {"GET", "/_search", `{"query":{"match_all":{}}}`},
		{"POST", "/_search", "{ /* all */ \"size\":1}"},
		{"POST", "/_count", `{"query":{"match_all":{}}}`},
		{"POST", "/_bulk", "{\"index\":{}}\n{\"a\":1}\n"},
		{"POST", "/customers/_bulk", "{\"index\":{}}\n{\"a\":1}\n"},
		{"PUT", "/shop", ""}, {"PUT", "/shop/_doc/1", `{"a":1}`},
		{"POST", "/_search", `{"size":1,"x":"` + strings.Repeat("a", 70<<10) + `"}`},
	} {
		if rec := esBody(t, c[0], c[1], c[2]); rec.Code != 200 {
			t.Errorf("%s %s %.40q: %d %s", c[0], c[1], c[2], rec.Code, rec.Body.String())
		}
	}
	req := httptest.NewRequest("POST", "/_search", strings.NewReader("size: 1\n"))
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	if elastic(rec, req); rec.Code != 200 {
		t.Errorf("yaml: %d", rec.Code)
	}
	// a scroll id alone is a body too
	id := esScrollID("_all", 10, 10)
	if rec := esBody(t, "POST", "/_search/scroll", id); rec.Code != 200 {
		t.Errorf("scroll: %d", rec.Code)
	}
}
