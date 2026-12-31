package main

// Attackers often write an address with a hole in it: /bins/$A, where the script
// puts the kind of processor into A. This reads the script, runs nothing, and
// fills the hole with every value the script itself spells out. When it is not
// sure it leaves the hole, and an address with a hole is never reported.

import (
	"cmp"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const urlsPerText = 40 // addresses kept from one command, and for one attacker

// foundURL is one address of a text, and how the text spells it.
type foundURL struct {
	URL string
	As  []string
}

var (
	reVarHole = regexp.MustCompile("\\$[\\w{(@*#?!$-]|[`{}]")
	reVarIFS  = regexp.MustCompile(`\\?\$(?:IFS\b|\{IFS\b[^}]*\})`)
	reVarRef  = regexp.MustCompile(`\\?\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})`)
	reVarGoes = regexp.MustCompile(`^(?:\\?\$[\w{][^\s'"<>&|;)]*|"\\?\$[\w{][^\s'"<>&|;)]*")+`)
	reVarBits = regexp.MustCompile(`^(?:"[\w./$\\][^\s'"<>&|;)]*"|'[\w./][^\s'"<>&|;)]*')[^\s'"<>&|;)]*`)
	reVarSafe = regexp.MustCompile(`^[\w.:/@%+~=,?#-]+$`)
	reVarSet  = regexp.MustCompile(`^([A-Za-z_]\w*)(\+?)=`)
	reVarKey  = regexp.MustCompile(`^(?:if|then|elif|else|fi|for|select|while|until|do|done|case|esac|time|function|export|local|readonly|declare|typeset|read|unset|getopts|mapfile|readarray|eval|source)(?:[\s;(&|]|$)`)
	reVarFor  = regexp.MustCompile(`^(?:for|select)\s+([A-Za-z_]\w*)\s+in(?:[ \t]|$)`)
	reVarCase = regexp.MustCompile(`^case\s+[^\n]*?\s+in(?:\s|$)`)
	reVarFunc = regexp.MustCompile(`^(?:function\s+)?[\w.-]+\s*\(\s*\)\s*\{|^function\s+[\w.-]+\s*\{`)
	reVarName = regexp.MustCompile(`[A-Za-z_]\w*`)
)

// urlHoles tells whether an address still has a part only the script can fill.
func urlHoles(u string) bool { return reVarHole.MatchString(u) }

// foundURLs finds the http(s) URLs of a text, without those that point home, and
// what wget and curl fetch without saying http (urlbare.go). One
// with variables becomes every address it stands for, or stays as it is.
func foundURLs(text string) []foundURL {
	var out []foundURL
	var vars *shellVars
	add := func(u, as string) {
		pu, err := url.Parse(u)
		if err != nil || len(u) > urlMax || pu.Hostname() == "" || pu.Hostname() == "localhost" {
			return
		}
		if ip := net.ParseIP(pu.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()) {
			return
		}
		if i := slices.IndexFunc(out, func(f foundURL) bool { return f.URL == u }); i >= 0 {
			if !slices.Contains(out[i].As, as) {
				out[i].As = append(out[i].As, as)
			}
		} else if len(out) < urlsPerText {
			out = append(out, foundURL{u, []string{as}})
		}
	}
	for _, at := range reURLFull.FindAllStringIndex(text, 40) {
		as := urlTrim(urlWord(text, at[0], at[1]))
		if !strings.Contains(as, "$") {
			add(cmp.Or(unbroken(as), as), as)
			continue
		}
		bare := strings.NewReplacer(`"`, "", "'", "", `\$`, "$").Replace(as)
		if at[0] > 0 && text[at[0]-1] == '\'' || strings.Contains(as, "'$") { // nothing is filled in there
			add(bare, as)
			continue
		}
		if vars == nil {
			vars = readShell(text)
		}
		full := vars.fill(bare, at[0])
		if len(full) == 0 {
			add(bare, as)
		}
		for _, u := range full {
			add(u, as)
		}
	}
	bareURLs(text, add)
	return out
}

// urlWord is an address up to its end: "http://a/"$B goes on after the quote.
func urlWord(text string, from, to int) string {
	if i := reVarIFS.FindStringIndex(text[from:to]); i != nil { // a space, written another way
		return text[from : from+i[0]]
	}
	if to < len(text) && from > 0 && text[to] == text[from-1] { // the quote closes: only a variable can follow
		if m := reVarGoes.FindString(text[to+1:]); m != "" {
			to += 1 + len(m)
		}
	}
	for m := " "; m != "" && to-from <= urlMax; to += len(m) {
		m = reVarBits.FindString(text[to:])
	}
	return text[from:to]
}

// urlTrim takes off what follows an address in a sentence, not the end of ${A}.
func urlTrim(u string) string {
	for u != "" && strings.IndexByte(".,;)]}`", u[len(u)-1]) >= 0 {
		if u[len(u)-1] == '}' && strings.Count(u, "{") >= strings.Count(u, "}") {
			break
		}
		u = u[:len(u)-1]
	}
	return u
}

// ---------- the variables of a script ----------

// shellBlock is a part of the script that may not run: one branch of an if or a
// case, the body of a loop or a function, what follows && or ||.
type shellBlock struct {
	id, branch int
	end        string // what closes it
	always     bool   // ( and {: they run like the rest
	other      bool   // it has a branch for everything else
}

type shellPath []shellBlock

// shellSet is one place where a variable gets its value.
type shellSet struct {
	at   int
	name string
	vals []string // none when the script works it out
	path shellPath
	loop int  // the loop that goes through vals
	bad  bool // changed in a way this does not follow
	over int  // every branch of this block set it: what it held before is gone
}

type shellVars struct {
	sets  []shellSet
	where []shellSet // the path from each point on
	left  int        // work still allowed: the script is an attacker's
}

func (p shellPath) under(q shellPath) bool { // q is p, or holds it
	if len(q) > len(p) {
		return false
	}
	for i := range q {
		if p[i].id != q[i].id || p[i].branch != q[i].branch {
			return false
		}
	}
	return true
}

func (p shellPath) in(id int) bool {
	return slices.ContainsFunc(p, func(b shellBlock) bool { return b.id == id })
}

func (p shellPath) apart(q shellPath) bool { // two branches of which only one runs
	return slices.ContainsFunc(p, func(b shellBlock) bool {
		return slices.ContainsFunc(q, func(c shellBlock) bool { return b.id == c.id && b.branch != c.branch })
	})
}

// readShell notes where a script gives its variables a value. It is no shell: it
// knows assignments, for lists, and which parts may not run.
func readShell(text string) *shellVars {
	v := &shellVars{left: 20000}
	var stack []shellBlock
	ids, chain, or, cond := 0, 0, 0, false
	path := func() (p shellPath) {
		for _, b := range stack {
			if !b.always {
				p = append(p, b)
			}
		}
		if cond {
			p = append(p, shellBlock{id: -1 - chain, branch: or})
		}
		return
	}
	i, start, keep := 0, true, false
	mark := func() { v.where = append(v.where, shellSet{at: i, path: path()}) }
	set := func(s shellSet) {
		if len(v.sets) < 2000 {
			s.at, s.path = i, path()
			v.sets = append(v.sets, s)
		}
	}
	push := func(end string, always bool) int {
		ids++
		if len(stack) < 100 {
			stack = append(stack, shellBlock{id: ids, branch: 1, end: end, always: always})
		}
		return ids
	}
	pop := func(end string) {
		for k := len(stack) - 1; k >= 0; k-- {
			if stack[k].end != end {
				continue
			}
			b := stack[k]
			stack, cond = stack[:k], false
			if !b.other {
				return
			}
			in, names := map[string]map[int]bool{}, []string{}
			for _, s := range v.sets {
				if n := len(s.path); n > 0 && s.path[n-1].id == b.id && s.over == 0 {
					if in[s.name] == nil {
						in[s.name], names = map[int]bool{}, append(names, s.name)
					}
					in[s.name][s.path[n-1].branch] = true
				}
			}
			for _, name := range names {
				if len(in[name]) == b.branch-cond01(end == "esac") {
					set(shellSet{name: name, over: b.id})
				}
			}
			return
		}
	}
	next := func() { chain, or, cond, start, keep = chain+1, 0, false, true, false }
	for i < len(text) {
		c, rest := text[i], text[i:]
		switch {
		case c == '\n' || c == ';':
			next()
			i++
			mark()
			continue
		case strings.HasPrefix(rest, "&&"), strings.HasPrefix(rest, "||"):
			if c == '|' {
				or++
			}
			cond, start, keep = true, true, false
			i += 2
			mark()
			continue
		case c == '&':
			if i > 0 && text[i-1] == '>' || strings.HasPrefix(rest, "&>") {
				i++
				continue
			}
			next()
			i++
			start = i == len(text) || strings.IndexByte(" \t\r\n", text[i]) >= 0 // x?a=1&b=2
			mark()
			continue
		case c == '|' || c == '`' || c == '"' || c == '\'':
			start, keep = true, false
			i++
			continue
		case c == '(':
			push(")", true)
			start = true
			i++
			continue
		case c == ')':
			if n := len(stack); n > 0 && stack[n-1].end == "esac" { // a pattern of case ends here
				stack[n-1].branch++
				stack[n-1].other = stack[n-1].other || strings.HasSuffix(strings.TrimRight(text[:i], " \t"), "*") && reVarStar.MatchString(text[max(0, i-20):i])
				next()
			} else {
				pop(")")
			}
			start = true
			i++
			mark()
			continue
		case strings.IndexByte(" \t\r", c) >= 0:
			i++
			continue
		case c == '#' && (i == 0 || strings.IndexByte(" \t\r\n;", text[i-1]) >= 0):
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				i += n
			} else {
				i = len(text)
			}
			continue
		case c == '{' && start && len(rest) > 1 && strings.IndexByte(" \t\r\n", rest[1]) >= 0:
			push("}", true)
			i++
			continue
		case c == '}' && start:
			pop("}")
			start = false
			i++
			mark()
			continue
		}
		short := rest[:min(len(rest), 300)]
		if start && !keep {
			if m := reVarFunc.FindString(short); m != "" {
				push("}", false)
				i += len(m)
				mark()
				continue
			}
			if key := strings.TrimRight(reVarKey.FindString(short), " \t\r\n;(&|"); key != "" {
				switch key {
				case "if":
					push("fi", false)
				case "while", "until":
					push("done", false)
				case "elif", "else":
					if n := len(stack); n > 0 && stack[n-1].end == "fi" {
						stack[n-1].branch++
						stack[n-1].other = key == "else"
					}
				case "fi", "done", "esac":
					i += len(key)
					pop(key)
					start = false
					mark()
					continue
				case "for", "select":
					m := reVarFor.FindStringSubmatch(short)
					if m == nil {
						push("done", false)
						if n := reVarName.FindString(strings.TrimSpace(short[len(key):])); n != "" {
							set(shellSet{name: n, bad: true})
						}
						start = false
						break
					}
					i += len(m[0])
					var vals []string
					for i < len(text) && strings.IndexByte(";\n)&|", text[i]) < 0 {
						if strings.IndexByte(" \t\r", text[i]) >= 0 {
							i++
							continue
						}
						w, end, quoted, ok := shellWord(text, i)
						if ok {
							if w, ok = v.value(w, i, path()); ok && !quoted {
								vals = append(vals, strings.Fields(w)...)
							} else if ok {
								vals = append(vals, w)
							}
						}
						i = max(end, i+1)
					}
					id := push("done", false)
					set(shellSet{name: m[1], vals: vals, loop: id})
					mark()
					continue
				case "case":
					if m := reVarCase.FindString(short); m != "" {
						i += len(m)
						push("esac", false)
						stack[len(stack)-1].branch = 1
						start = false
						mark()
						continue
					}
					start = false
				case "export", "local", "readonly", "declare", "typeset":
					keep = true
				case "read", "unset", "getopts", "mapfile", "readarray":
					end := strings.IndexAny(rest, ";\n|&)<")
					if end < 0 {
						end = len(rest)
					}
					for _, n := range reVarName.FindAllString(rest[len(key):end], 20) {
						set(shellSet{name: n, bad: true})
					}
					start = false
				case "eval", "source":
					start = false
				}
				i += len(key)
				mark()
				continue
			}
		}
		if m := reVarSet.FindStringSubmatch(short); m != nil {
			if !start {
				set(shellSet{name: m[1], bad: true}) // not where a shell takes one: do not guess
				i += len(m[0])
				continue
			}
			w, end, _, ok := shellWord(text, i+len(m[0]))
			stays, after := keep, strings.TrimLeft(text[end:min(len(text), end+300)], " \t\r")
			for !stays { // A=1 B=2 keeps both, A=1 wget only lends it to wget
				if after == "" || strings.IndexByte(";\n&|)}#'\"`", after[0]) >= 0 {
					stays = true
				} else if n := reVarSet.FindString(after); n != "" {
					_, e, _, _ := shellWord(after, len(n))
					after = strings.TrimLeft(after[e:], " \t\r")
				} else {
					break
				}
			}
			s := shellSet{name: m[1], bad: m[2] != ""}
			if ok && !s.bad {
				if w, ok = v.value(w, i, path()); ok && w != "" {
					s.vals = []string{w}
				}
			}
			i = end
			if stays {
				set(s)
			}
			continue
		}
		start = start && keep // export -x A=1
		if n := strings.IndexAny(rest[1:], " \t\r\n;&|()\"'`"); n >= 0 {
			i += 1 + n
		} else {
			i = len(text)
		}
	}
	return v
}

var reVarStar = regexp.MustCompile(`(?:^|[\s;(|])\*\s*$`)

func cond01(b bool) int {
	if b {
		return 1
	}
	return 0
}

// shellWord reads one word, quotes taken off. Not ok when a part of it is the
// answer of a command, a list of files, or a $ that is only a sign.
func shellWord(text string, i int) (w string, end int, quoted, ok bool) {
	var out strings.Builder
	ok = true
	quote := byte(0)
	for ; i < len(text); i++ {
		c := text[i]
		switch {
		case quote == '\'' && c != '\'':
			ok = ok && c != '$'
			out.WriteByte(c)
		case c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote, quoted = c, true
		case c == '`':
			ok = false
			if n := strings.IndexByte(text[i+1:], '`'); n >= 0 {
				i += n + 1
			}
		case c == '$' && i+1 < len(text) && text[i+1] == '(':
			ok = false
			deep := 0
			for i++; i < len(text); i++ {
				if text[i] == '(' {
					deep++
				} else if text[i] == ')' {
					if deep--; deep == 0 {
						break
					}
				}
			}
		case quote == 0 && strings.IndexByte(" \t\r\n;&|()<>", c) >= 0:
			return out.String(), i, quoted, ok
		case quote == 0 && strings.IndexByte("*?[{", c) >= 0 && !(c == '{' && i > 0 && text[i-1] == '$'), c == '\\':
			ok = false
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.String(), min(i, len(text)), quoted, ok && quote == 0
}

// value fills the variables of a value, when each can hold only one thing.
func (v *shellVars) value(w string, at int, path shellPath) (string, bool) {
	ok := true
	w = reVarRef.ReplaceAllStringFunc(w, func(ref string) string {
		if !ok {
			return ""
		}
		vals, _ := v.held(reVarName.FindString(ref), at, path)
		if len(vals) != 1 {
			ok = false
			return ""
		}
		return vals[0]
	})
	return w, ok && len(w) <= 4*urlMax && !strings.Contains(w, "$")
}

// held is what a variable can hold at a point of the script, and where it got it.
func (v *shellVars) held(name string, at int, path shellPath) ([]string, []shellSet) {
	var live []shellSet
	for _, s := range v.sets {
		if v.left--; v.left < 0 {
			return nil, nil
		}
		if s.at > at || s.name != name || s.path.apart(path) {
			continue
		}
		live = slices.DeleteFunc(live, func(x shellSet) bool {
			if s.over != 0 {
				return !x.path.in(s.over)
			}
			return path.under(s.path) || x.path.under(s.path)
		})
		if s.over == 0 {
			live = append(live, s)
		}
	}
	var vals []string
	for _, s := range live {
		if s.bad {
			return nil, nil
		}
		got := s.vals
		if s.loop != 0 && !path.in(s.loop) && len(got) > 0 {
			got = got[len(got)-1:] // after the loop: the last one
		}
		for _, x := range got {
			if !slices.Contains(vals, x) {
				vals = append(vals, x)
			}
		}
	}
	return vals, live
}

// fill gives every address u stands for at a point of the script, or none.
func (v *shellVars) fill(u string, at int) []string {
	var path shellPath
	for _, w := range v.where {
		if w.at > at {
			break
		}
		path = w.path
	}
	type hole struct {
		name string
		vals []string
		sets []shellSet
	}
	var holes []hole // those that can hold more than one thing, or may not be set
	out := []string{u}
	for _, m := range reVarRef.FindAllString(u, -1) {
		name := reVarName.FindString(m)
		if slices.ContainsFunc(holes, func(h hole) bool { return h.name == name }) {
			continue
		}
		vals, sets := v.held(name, at, path)
		if len(vals) == 0 || slices.ContainsFunc(vals, func(x string) bool { return !reVarSafe.MatchString(x) }) {
			return nil
		}
		h := hole{name, vals, sets}
		if len(vals) > 1 || len(sets) > 1 || !path.under(sets[0].path) {
			for _, o := range holes {
				if o.name != "" && !shellApart(o.sets, h.sets) {
					return nil // one goes with the other: not every pair exists
				}
			}
		} else {
			h.name = ""
		}
		var grown []string
		for _, x := range out {
			for _, val := range vals {
				if len(grown) < urlsPerText {
					grown = append(grown, reVarRef.ReplaceAllStringFunc(x, func(ref string) string {
						if reVarName.FindString(ref) == name {
							return val
						}
						return ref
					}))
				}
			}
		}
		out, holes = grown, append(holes, h)
	}
	if slices.ContainsFunc(out, urlHoles) {
		return nil
	}
	return out
}

// shellApart: the values of two variables do not depend on each other. Sure only
// for a loop, and for what is not set inside it.
func shellApart(x, y []shellSet) bool {
	a, b := len(x) == 1 && x[0].loop != 0, len(y) == 1 && y[0].loop != 0
	inside := func(sets []shellSet, loop int) bool {
		return slices.ContainsFunc(sets, func(s shellSet) bool { return s.path.in(loop) })
	}
	switch {
	case a && b:
		return true
	case a:
		return !inside(y, x[0].loop)
	case b:
		return !inside(x, y[0].loop)
	}
	return false
}
