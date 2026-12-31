package main

// An address does not need http:// in front: wget and curl add it by themselves.
// And a script can break one with backslashes, which the program that reads it
// drops. Both hide a download from whoever searches for http://.

import (
	"path"
	"regexp"
	"strings"
)

var (
	reBare = regexp.MustCompile(`(?i)^((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9_-]+\.)+[a-z]{2,})(?::\d{1,5})?/[\w./@%+~=,?&#:-]*$`)
	reHost = regexp.MustCompile(`(?i)^(?:[^/@]*@)?(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9_-]+\.)+[a-z]{2,})(?::\d{1,5})?$`)
	reFlag = regexp.MustCompile(`^-[A-Za-z]+$`)
)

// bareGets are the programs that take such an address, with the one-letter options
// that are followed by something else. cd1 and wd1 are what crews rename them to.
var bareGets = map[string]string{
	"curl": "oHAexdbuwXFmTKrCEcyYzQtU", "cd1": "oHAexdbuwXFmTKrCEcyYzQtU",
	"wget": "OoUTtPeQwaiB", "wd1": "OoUTtPeQwaiB",
}

// bareLong are the long options followed by something that may look like an address.
var bareLong = map[string]bool{"--output": true, "--output-document": true, "--output-file": true, "--header": true, "--user-agent": true,
	"--referer": true, "--proxy": true, "--data": true, "--data-raw": true, "--data-binary": true, "--config": true, "--directory-prefix": true, "--resolve": true}

// bareURLs finds what wget and curl are given without http://. A number is always
// kept; a name only when it is plainly a program, or the script runs what it gets:
// "curl ipinfo.io/org" asks for words.
func bareURLs(text string, add func(u, as string)) {
	for _, seg := range reCmdSep.Split(text, -1) {
		takes, on, skip, quote := "", false, false, ""
		for _, w := range strings.Fields(seg) {
			if quote != "" { // the rest of what an option was given
				if strings.HasSuffix(w, quote) {
					quote = ""
				}
				continue
			}
			if q := w[:1]; skip && (q == `"` || q == "'") && (len(w) == 1 || !strings.HasSuffix(w, q)) {
				skip, quote = false, q
				continue
			}
			w = strings.Trim(w, "\"'`()$")
			if t, ok := bareGets[strings.ToLower(path.Base(w))]; ok {
				takes, on, skip = t, true, false
				continue
			}
			switch {
			case !on:
			case skip:
				skip = false
			case strings.HasPrefix(w, "-"):
				skip = bareLong[w] || reFlag.MatchString(w) && strings.IndexByte(takes, w[len(w)-1]) >= 0
			default:
				m := reBare.FindStringSubmatch(w)
				if m == nil || !shareable("http://"+w) {
					continue
				}
				file, _, _ := strings.Cut(w, "?")
				if reIPv4.MatchString(m[1]) || reIdleProgram.MatchString(path.Base(file)) || urlRuns(text, w) {
					add("http://"+w, w)
				}
			}
		}
	}
}

// unbroken is an address without the backslashes in the name of its server, or ""
// when there are none, or what is left is no server.
func unbroken(as string) string {
	scheme, rest, _ := strings.Cut(as, "://")
	host, file, ok := strings.Cut(rest, "/")
	if !ok || !strings.Contains(host, `\`) || strings.Contains(as, "$") {
		return ""
	}
	if host = strings.ReplaceAll(host, `\`, ""); !reHost.MatchString(host) {
		return ""
	}
	return scheme + "://" + host + "/" + strings.ReplaceAll(reLabNewl.ReplaceAllString(file, ""), `\`, "")
}
