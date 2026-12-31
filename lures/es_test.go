package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func esDo(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "203.0.113.7:4444"
	rec := httptest.NewRecorder()
	elastic(rec, req)
	return rec
}

// Answers of a real Elasticsearch 7.10.2: Shodan and Censys hash them, so a
// decoy that answers every path with search hits is one fingerprint for all.
func TestESUnknownPathsAnswerLikeES(t *testing.T) {
	notFound := `{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index [favicon.ico]","resource.type":"index_or_alias","resource.id":"favicon.ico","index_uuid":"_na_","index":"favicon.ico"}],"type":"index_not_found_exception","reason":"no such index [favicon.ico]","resource.type":"index_or_alias","resource.id":"favicon.ico","index_uuid":"_na_","index":"favicon.ico"},"status":404}`
	for _, c := range []struct {
		method, path string
		code         int
		body         string
	}{
		// /favicon.ico is a valid index name, so ES runs "get index" on it
		{"GET", "/favicon.ico", 404, notFound},
		{"GET", "/backup/_search", 404, strings.ReplaceAll(notFound, "favicon.ico", "backup")},
		{"GET", "/a/b/c", 400, `{"error":"no handler found for uri [/a/b/c] and method [GET]"}`},
		{"GET", "/.git/config", 400, `{"error":"no handler found for uri [/.git/config] and method [GET]"}`},
		{"GET", "/Admin", 400, `{"error":{"root_cause":[{"type":"invalid_index_name_exception","reason":"Invalid index name [Admin], must be lowercase","index_uuid":"_na_","index":"Admin"}],"type":"invalid_index_name_exception","reason":"Invalid index name [Admin], must be lowercase","index_uuid":"_na_","index":"Admin"},"status":400}`},
		{"GET", "/_wat", 400, `{"error":{"root_cause":[{"type":"invalid_index_name_exception","reason":"Invalid index name [_wat], must not start with '_', '-', or '+'","index_uuid":"_na_","index":"_wat"}],"type":"invalid_index_name_exception","reason":"Invalid index name [_wat], must not start with '_', '-', or '+'","index_uuid":"_na_","index":"_wat"},"status":400}`},
	} {
		rec := esDo(t, c.method, c.path)
		if rec.Code != c.code || rec.Body.String() != c.body {
			t.Errorf("%s %s: got %d %s\nwant %d %s", c.method, c.path, rec.Code, rec.Body.String(), c.code, c.body)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=UTF-8" {
			t.Errorf("%s: content type %q", c.path, ct)
		}
	}
}

func TestESKnownIndicesStillServeData(t *testing.T) {
	for _, p := range []string{"/customers/_search", "/_search", "/_all/_search", "/invoices/_search?q=*"} {
		rec := esDo(t, "GET", p)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hits":{"total"`) {
			t.Errorf("%s must return hits: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	rec := esDo(t, "GET", "/payments")
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"payments":{"aliases":{},"mappings":{`) {
		t.Errorf("GET /payments must be index metadata: %d %s", rec.Code, rec.Body.String())
	}
	if rec := esDo(t, "HEAD", "/favicon.ico"); rec.Code != 404 {
		t.Errorf("HEAD of a missing index: %d", rec.Code)
	}
}

// 7.10 has no X-elastic-product header: it arrived in 7.14.
func TestESHasNoLaterVersionHeader(t *testing.T) {
	if rec := esDo(t, "GET", "/"); rec.Header().Get("X-elastic-product") != "" {
		t.Fatal("X-elastic-product gives away a version newer than 7.10.2")
	}
}

// A cleartext HTTP/2 preface gets no HTTP answer: the connection just closes.
func TestESClosesOnHTTP2Preface(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(elastic))
	defer s.Close()
	c, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, _ := io.ReadAll(c)
	if len(b) != 0 {
		t.Fatalf("answered the HTTP/2 preface: %q", b)
	}
}

// POST /sdk is how nmap looks for VMware: it writes nothing, and Elasticsearch refuses it.
func TestESPostToANameIsNotAWrite(t *testing.T) {
	logs := captureLog(t)
	for _, p := range []string{"/sdk", "/"} {
		if rec := esBody(t, "POST", p, "<soap/>"); rec.Code != 405 || !strings.Contains(rec.Body.String(), "Incorrect HTTP method for uri ["+p+"] and method [POST]") {
			t.Errorf("POST %s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if out := logs(); strings.Contains(out, `"action":"write"`) || !strings.Contains(out, `"action":"query","detail":"POST /sdk"`) {
		t.Errorf("log: %s", out)
	}
	for _, c := range [][2]string{{"PUT", "/sdk"}, {"POST", "/_bulk"}, {"POST", "/invoices/_doc"}} {
		logs := captureLog(t)
		esBody(t, c[0], c[1], `{"a":1}`)
		if out := logs(); !strings.Contains(out, `"action":"write"`) {
			t.Errorf("%s %s is a write: %s", c[0], c[1], out)
		}
	}
	logs = captureLog(t)
	esBody(t, "POST", "/read_me", `{"message":"send 0.01 BTC to get your data back"}`)
	if out := logs(); !strings.Contains(out, `"action":"ransom"`) {
		t.Errorf("a note left on a bare name is still a note: %s", out)
	}
}
