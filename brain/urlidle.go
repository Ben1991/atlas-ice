package main

// Not every address in a script is malware. A bot may ask a web page for a name to
// use, and old lines stay switched off in a comment. Such an address is kept and
// shown in the dossier, but nobody is offered to report it. The benefit of the
// doubt goes the other way: whatever is not plainly harmless is still offered.

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// what the script does with an address, when it is no download
const (
	urlIdleComment = "comment" // the line is switched off
	urlIdleText    = "text"    // it reads words from it, and never runs or saves them
)

var urlIdleWhy = map[string]string{
	urlIdleComment: "The line is switched off in the script: nothing is downloaded from here.",
	urlIdleText:    "The script only reads text from it, and never runs or saves it.",
}

var (
	reIdleLead   = regexp.MustCompile(`^(?:[\s{(]|(?:then|do|else)\s)+`)
	reIdleSub    = regexp.MustCompile(`^\s*(?:sub|def|function|func)\s+(\w+)|^\s*(\w+)\s*\(\)\s*\{`)
	reIdleAssign = regexp.MustCompile(`^(?:(?:my|our|local|var|let|const|export|readonly)\s+)?[$@]?(\w+)\s*=\s*([^=~].*)$`)
	reIdleReturn = regexp.MustCompile(`^return\b\s*(.*)$`)
	// the whole value is a call with the address, or what curl prints
	reIdleCall  = regexp.MustCompile(`^&?[\w:.$>-]+\(\s*["']\x00["']\s*\)(?:\.\w+(?:\(\s*\))?)*[\s})]*$`)
	reIdleCurl  = regexp.MustCompile("^[\"']?(?:\\$\\(|`)\\s*curl\\s[^|<>`()]*\x00[^|<>`()]*[)`][\"']?[\\s})]*$")
	reIdleWget  = regexp.MustCompile("^[\"']?(?:\\$\\(|`)\\s*wget\\s[^|<>`()]*[)`][\"']?[\\s})]*$")
	reIdleWOut  = regexp.MustCompile(`\s-(?:[a-zA-Z]*O\s*|-output-document[= ])-(?:\s|[)` + "`" + `]|$)`)
	reIdleCSave = regexp.MustCompile(`\s(?:-[a-zA-Z]*[oOJ]|--output|--remote)`)
	// names of functions that save or run what they fetch
	reIdleCalls = regexp.MustCompile(`(\w+)\s*\(`)
	reIdleSaver = regexp.MustCompile(`(?i)store|retrieve|download|save|mirror|exec|system|popen|eval|include|require|import|load|run`)
	// what turns text into a file, a program or another download
	reIdleUse = regexp.MustCompile("(?i)\\b(?:eval|exec\\w*|system\\w*|popen|spawn\\w*|qx|(?:ba|da|a|z|k)?sh|python[\\d.]*|perl|php|ruby|node|source|xargs|chmod|nohup|tee|f?open|f?write\\w*|file_put_contents|syswrite|base64\\w*|b64\\w*|decode\\w*|unpack|gzip|gunzip|zcat|openssl|curl|wget|tftp|https?|include|require|import)\\b|`|(?:^|[^-=])>\\s*[\"'&$/\\w.]|\\bprint\\s*\\(?\\s*(?:\\{|[A-Z]+\\b)")
	// a file with one of these names is a program, whatever holds it
	reIdleProgram = regexp.MustCompile(`(?i)\.(?:sh|bash|pl|py|rb|js|ps1|bat|cmd|vbs|exe|dll|elf|bin|so|ko|out|jar|apk|deb|rpm|gz|tgz|xz|bz2|zip|tar|7z|rar|x86(?:_64)?|i[3-6]86|amd64|arm\w*|aarch64|mips\w*|mpsl|ppc|sh4|spc|m68k)$`)
)

// urlIdle tells why an address in a script is no download: every place it stands in
// is a comment, or keeps the answer as words. "" when it may be one.
func urlIdle(text, u string) string {
	if u == "" {
		return ""
	}
	type part struct{ in, text string }
	var parts []part
	names, out := map[string]bool{}, ""
	in := ""
	for _, line := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\x00", " "), u, "\x00"), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "#!") || strings.HasPrefix(l, "//") {
			if strings.Contains(l, "\x00") && out == "" {
				out = urlIdleComment
			}
			continue
		}
		if m := reIdleSub.FindStringSubmatchIndex(line); m != nil {
			if m[2] >= 0 {
				in = line[m[2]:m[3]]
			} else {
				in = line[m[4]:m[5]]
			}
			if i := strings.IndexByte(line, '{'); i >= 0 {
				line = line[i:]
			} else {
				line = ""
			}
		}
		for _, s := range reURLSplit.Split(line, -1) {
			s = strings.TrimSpace(reIdleLead.ReplaceAllString(s, ""))
			if s == "" {
				continue
			}
			if !strings.Contains(s, "\x00") {
				parts = append(parts, part{in, s})
				continue
			}
			keeps, value := in, ""
			if m := reIdleAssign.FindStringSubmatch(s); m != nil {
				keeps, value = m[1], m[2]
			} else if m := reIdleReturn.FindStringSubmatch(s); m != nil {
				value = m[1]
			}
			if keeps == "" || !readsText(value) {
				return ""
			}
			names[keeps], out = true, urlIdleText
		}
	}
	if out != urlIdleText {
		return out
	}
	if pu, err := url.Parse(u); err != nil || reIdleProgram.MatchString(path.Base(pu.Path)) {
		return ""
	}
	// follow the words: into other variables, and out of the functions that return them
	for round := 0; round < 8; round++ {
		grown := false
		for _, p := range parts {
			if !holdsName(p.text, names) {
				continue
			}
			if reIdleUse.MatchString(p.text) || startsName(p.text, names) {
				return ""
			}
			for _, m := range reIdleCalls.FindAllStringSubmatch(p.text, -1) {
				if reIdleSaver.MatchString(m[1]) {
					return ""
				}
			}
			to := ""
			if m := reIdleAssign.FindStringSubmatch(p.text); m != nil {
				if !holdsName(m[2], names) {
					continue
				}
				to = m[1]
			} else if reIdleReturn.MatchString(p.text) {
				to = p.in
			}
			if to != "" && !names[to] {
				names[to], grown = true, true
			}
		}
		if !grown {
			return urlIdleText
		}
	}
	return "" // lost track of it
}

// readsText tells whether a value is what an address answers, and nothing else. The
// address stands in it as a zero byte.
func readsText(v string) bool {
	switch {
	case reIdleCall.MatchString(v):
		return !reIdleSaver.MatchString(v[:strings.IndexByte(v, '(')])
	case reIdleCurl.MatchString(v):
		return !reIdleCSave.MatchString(v)
	case reIdleWget.MatchString(v):
		return reIdleWOut.MatchString(v)
	}
	return false
}

var reIdleWord = regexp.MustCompile(`\w+`)

func holdsName(s string, names map[string]bool) bool {
	for _, w := range reIdleWord.FindAllString(s, -1) {
		if names[w] {
			return true
		}
	}
	return false
}

var reIdleFirst = regexp.MustCompile(`^["']?\$\{?(\w+)\}?["']?(\s*(?:=|\.=|\[))?`)

// startsName: the words are run as a command.
func startsName(s string, names map[string]bool) bool {
	m := reIdleFirst.FindStringSubmatch(s)
	return m != nil && names[m[1]] && m[2] == ""
}
