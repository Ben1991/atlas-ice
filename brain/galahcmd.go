package main

// What a request to the Galah decoy carries. Exploits put a command in a form, in a
// JSON job or in the address itself: that is what is worth reading, not the path.

import (
	"encoding/json"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var reGalahCmd = regexp.MustCompile("(?i)(?:^|[\\s;&|(/\"'`=>])(?:(?:wget|curl|tftp|ftpget|cd1|wd1)\\s+(?:-|https?:|\\d{1,3}\\.)|chmod\\s+(?:[+]|[0-7]{3})|(?:ba)?sh\\s+-[ci]\\b)")

// galahText is a request as its receiver reads it: one value a line, nothing encoded.
func galahText(target, body string) string {
	var out []string
	if _, q, ok := strings.Cut(target, "?"); ok {
		out = append(out, formValues(q))
	}
	body = strings.TrimSpace(body)
	var v any
	switch {
	case body == "":
	case json.Unmarshal([]byte(body), &v) == nil:
		out = append(out, jsonStrings(v)...)
	case body[0] == '{' || body[0] == '[': // cut short
		out = append(out, strings.NewReplacer(`\/`, "/", `\n`, "\n", `\"`, `"`).Replace(body))
	case strings.Contains(body, "<"):
		out = append(out, body)
	default:
		out = append(out, formValues(body))
	}
	return strings.Join(out, "\n")
}

func formValues(q string) string {
	parts := strings.Split(q, "&")
	for i, p := range parts {
		if s, err := url.QueryUnescape(p); err == nil {
			parts[i] = s
		}
	}
	return strings.Join(parts, "\n")
}

func jsonStrings(v any) []string {
	var out []string
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, x := range v {
			out = append(out, jsonStrings(x)...)
		}
	case map[string]any:
		var keys []string
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out = append(out, jsonStrings(v[k])...)
		}
	}
	return out
}

// galahCommand is the first command in such a text, "" when there is none.
func galahCommand(text string) string {
	for _, l := range strings.Split(text, "\n") {
		at := reGalahCmd.FindStringIndex(l)
		if at == nil {
			continue
		}
		if i := strings.LastIndexByte(l[:at[0]+1], '>'); i >= 0 && strings.Contains(l[:i], "<") { // the tag around it
			l = l[i+1:]
			if j := strings.Index(l, "</"); j >= 0 {
				l = l[:j]
			}
		}
		return strings.TrimSpace(l)
	}
	return ""
}

// galahURLs is urlsUnder without the pages a request only names.
func galahURLs(text string) map[string]urlNote {
	found := urlsUnder(text)
	maps.DeleteFunc(found, func(u string, n urlNote) bool { return !n.Hidden && !fetched(text, n.typed(u)) })
	return found
}

// galahTime reads the time of a line: Galah writes it as Go prints it, with the
// reading of the clock after it.
func galahTime(s string) (time.Time, error) {
	if at, err := time.Parse(time.RFC3339, s); err == nil {
		return at, nil
	}
	s, _, _ = strings.Cut(s, " m=")
	f := strings.Fields(s) // day, hour, offset, and a zone name that adds nothing
	return time.Parse("2006-01-02 15:04:05 -0700", strings.Join(f[:min(3, len(f))], " "))
}

// oldGalah hands over the commands in the logs still on disk.
func (b *brain) oldGalah(see func(at time.Time, ip, text string)) {
	files, _ := filepath.Glob(b.cfg.GalahLog + "*")
	room := int64(labReadMax)
	for _, f := range files {
		room = labReadLog(f, room, func(l []byte) {
			var e galahLine
			if json.Unmarshal(l, &e) != nil {
				return
			}
			path, _, _ := strings.Cut(e.Request.Request, " ")
			text := galahText(path, e.Request.Body)
			if at, err := galahTime(e.EventTime); err == nil && clean(e.SrcIP) != "" && galahCommand(text) != "" {
				see(at, clean(e.SrcIP), text)
			}
		})
	}
}
