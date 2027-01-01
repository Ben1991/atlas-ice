package main

// JSON in and out of the fake Elasticsearch: the _cat lists for who asks for
// JSON, and the refusal of a body that is not.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// esList is the answer of a _cat path: a table, or JSON with the same cells.
type esList struct {
	head  []string
	rows  [][]string
	right func(int) bool // columns aligned to the right
}

// esWantsJSON is how ES chooses: ?format= first, then the Accept header.
func esWantsJSON(r *http.Request) bool {
	f := r.URL.Query().Get("format")
	if f == "" {
		f = r.Header.Get("Accept")
	}
	f, _, _ = strings.Cut(strings.ToLower(f), ";")
	switch strings.TrimSpace(f) {
	case "json", "application/json", "application/*":
		return true
	}
	return false
}

func (l esList) write(w http.ResponseWriter, r *http.Request) {
	if esWantsJSON(r) { // the Content-Type is JSON already
		io.WriteString(w, l.json())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	_, verbose := r.URL.Query()["v"]
	io.WriteString(w, esCatTable(l.head, l.rows, l.right, verbose))
}

// json keeps the order of the columns; every value is a string, an empty cell is null.
func (l esList) json() string {
	var b strings.Builder
	b.WriteByte('[')
	for i, row := range l.rows {
		if i > 0 {
			b.WriteByte(',')
		}
		for k, v := range row {
			b.WriteString(map[bool]string{true: "{", false: ","}[k == 0])
			name, _ := json.Marshal(l.head[k])
			val := []byte("null")
			if v != "" {
				val, _ = json.Marshal(v)
			}
			b.Write(name)
			b.WriteByte(':')
			b.Write(val)
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')
	return b.String()
}

// esBadBody answers a request whose body is broken JSON, as 7.10.2 does before
// it looks at anything else. wrap is the error around the parser's own, if any:
// "mapper_parsing_exception" for a document, "parse_exception" for an index.
func esBadBody(r *http.Request, body, wrap string) (string, bool) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if len(body) >= maxBody || strings.Contains(ct, "yaml") || strings.Contains(ct, "smile") || strings.Contains(ct, "cbor") {
		return "", false // we cut it ourselves, or it is not JSON on purpose
	}
	kind, reason := jsonFault(body)
	if kind == "" {
		return "", false
	}
	q := func(s string) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.Encode(s)
		return strings.TrimSpace(b.String())
	}
	e, cause := `"type":"`+kind+`","reason":`+q(reason), ""
	if wrap != "" {
		said := map[string]string{"mapper_parsing_exception": "failed to parse", "parse_exception": "Failed to parse content to map"}[wrap]
		cause = `,"caused_by":{` + e + `}`
		e = `"type":"` + wrap + `","reason":"` + said + `"`
	}
	return `{"error":{"root_cause":[{` + e + `}],` + e + cause + `},"status":400}`, true
}

// esWriteWrap says what a write's body is, for esBadBody. ok is false where the
// body is one JSON per line.
func esWriteWrap(method, p string) (wrap string, ok bool) {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	switch last := seg[len(seg)-1]; {
	case last == "_bulk" || last == "_msearch":
		return "", false
	case len(seg) == 1 && !strings.HasPrefix(seg[0], "_"):
		return "parse_exception", true
	case len(seg) > 1 && !strings.HasPrefix(seg[0], "_") && (seg[1] == "_doc" || seg[1] == "_create" || !strings.HasPrefix(seg[1], "_")):
		return "mapper_parsing_exception", true
	}
	return "", true
}

const jsonSource = "[Source: (org.elasticsearch.common.bytes.AbstractBytesReference$MarkSupportingStreamInputWrapper); line: %d, column: %d]"

// jsonFault reads s as ES's parser (Jackson) does and returns the type and the
// words of its error, or "" when it can be read. Comments are allowed, as there.
func jsonFault(s string) (kind, reason string) {
	type open struct {
		name    string // Object or Array
		at      int
		entries int
	}
	where := func(i int) string { // i bytes were read
		line := strings.Count(s[:i], "\n")
		return fmt.Sprintf(jsonSource, line+1, i-strings.LastIndex(s[:i], "\n"))
	}
	eof := func(msg string) (string, string) {
		return "json_e_o_f_exception", "Unexpected end-of-input" + msg + "\n at " + where(len(s))
	}
	bad := func(i int, msg string) (string, string) {
		c, n := utf8.DecodeRuneInString(s[i:])
		return "json_parse_exception", fmt.Sprintf("Unexpected character ('%c' (code %d)): %s\n at %s", c, c, msg, where(i+n))
	}
	const values = "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
	i := 0
	blank := func() { // spaces and comments
		for i < len(s) {
			switch {
			case strings.IndexByte(" \t\r\n", s[i]) >= 0:
				i++
			case strings.HasPrefix(s[i:], "/*") && strings.Contains(s[i+2:], "*/"):
				i += 4 + strings.Index(s[i+2:], "*/")
			case strings.HasPrefix(s[i:], "//"):
				if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
					i += n
				} else {
					i = len(s)
				}
			default:
				return
			}
		}
	}
	text := func(what string) (string, string) { // i is on the opening quote
		for i++; i < len(s); i++ {
			switch c := s[i]; {
			case c == '"':
				i++
				return "", ""
			case c < ' ':
				return "json_parse_exception", fmt.Sprintf("Illegal unquoted character ((CTRL-CHAR, code %d)): has to be escaped using backslash to be included in %s\n at %s", c, what, where(i+1))
			case c == '\\':
				if i++; i < len(s) && strings.IndexByte(`"\/bfnrtu`, s[i]) < 0 {
					c, n := utf8.DecodeRuneInString(s[i:])
					return "json_parse_exception", fmt.Sprintf("Unrecognized character escape '%c' (code %d)\n at %s", c, c, where(i+n))
				}
			}
		}
		if what == "name" {
			return eof(" in field name")
		}
		return eof(": was expecting closing quote for a string value")
	}
	var in []open
	for {
		blank()
		if len(in) == 0 { // between root values: none is an empty body
			if i == len(s) {
				return "", ""
			}
		} else {
			top := &in[len(in)-1]
			closing := map[string]byte{"Object": '}', "Array": ']'}[top.name]
			if i == len(s) {
				return eof(": expected close marker for " + top.name + " (start marker at " + where(top.at) + ")")
			}
			if s[i] == closing {
				i++
				in = in[:len(in)-1]
				continue
			}
			if top.entries++; top.entries > 1 {
				if s[i] != ',' {
					return bad(i, "was expecting comma to separate "+top.name+" entries")
				}
				i++
				if blank(); i == len(s) {
					return eof(" within/between " + top.name + " entries")
				}
			}
			if top.name == "Object" {
				if s[i] != '"' {
					return bad(i, "was expecting double-quote to start field name")
				}
				if k, why := text("name"); k != "" {
					return k, why
				}
				if blank(); i == len(s) {
					return eof(" within/between Object entries")
				}
				if s[i] != ':' {
					return bad(i, "was expecting a colon to separate field name and value")
				}
				i++
				if blank(); i == len(s) {
					return eof(" within/between Object entries")
				}
			}
		}
		// a value
		switch c := s[i]; {
		case c == '{' || c == '[':
			in = append(in, open{name: map[byte]string{'{': "Object", '[': "Array"}[c], at: i})
			i++
		case c == '"':
			if k, why := text("string value"); k != "" {
				return k, why
			}
		case c == '-' || c >= '0' && c <= '9':
			for i++; i < len(s) && strings.IndexByte("0123456789+-.eE", s[i]) >= 0; i++ {
			}
		case c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			at := i
			for i++; i < len(s) && (s[i] == '_' || s[i] == '$' || s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z'); i++ {
			}
			if w := s[at:i]; w != "true" && w != "false" && w != "null" {
				if len(w) > 256 {
					w = w[:256] + "..."
				}
				return "json_parse_exception", "Unrecognized token '" + w + "': was expecting " + values + "\n at " + where(i)
			}
		default:
			return bad(i, "expected a valid value "+values)
		}
	}
}
