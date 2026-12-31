package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Every address is in one of three groups, and the numbers on the page are the
// lengths of its lists.
func TestLabGroupsAddUp(t *testing.T) {
	b := urlBrain(t, "9.9.9.9")
	now := time.Now().UTC()
	at := func(h int) string { return now.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	b.mu.Lock()
	b.S.URLInfo = map[string]*urlNote{}
	for name, n := range map[string]*urlNote{
		"wait":    {Used: at(-1)},
		"new":     {Used: at(-1), Checked: at(-1)},
		"known":   {Used: at(-1), Checked: at(-1), Listed: "online"},
		"covered": {Used: at(-1), Checked: at(-1), Listed: "online", Larted: true},
		"old":     {Used: at(-90)},
		"gone":    {Used: at(-2), Checked: at(-1), Listed: "offline"},
		"skip":    {Used: at(-1), Skip: at(-1)},
		"sent":    {Used: at(-9), Sent: at(-5), Checked: at(-5)},
		"up":      {Used: at(-9), Sent: at(-5), Checked: at(-1), Listed: "online"},
		"back":    {Used: at(-60), Sent: at(-99), Checked: at(-90), Listed: "offline"},
		"down":    {Used: at(-9), Sent: at(-5), Checked: at(-1), Listed: "offline", Up: at(-3)},
		"early":   {Used: at(-9), Sent: at(-5), Checked: at(-1), Listed: "offline"},
		"filed":   {Used: at(-90), Sent: at(-80), Filed: at(-1)},
	} {
		b.S.URLInfo["http://94.102.61.22/"+name] = n
	}
	list, st := b.downViews(now)
	b.mu.Unlock()
	got := map[string]int{}
	for _, v := range list {
		got[v.Group]++
		name := v.URL[strings.LastIndex(v.URL, "/")+1:]
		if name != "early" && v.State != name {
			t.Errorf("%s is %s", name, v.State)
		}
	}
	if got["decide"] != 3 || got["waiting"] != 3 || got["closed"] != 7 {
		t.Errorf("groups %v", got)
	}
	if st.Decide != got["decide"] || st.Waiting != got["waiting"] || st.Closed != got["closed"] {
		t.Errorf("%+v against %v", st, got)
	}
	if st.Reported != 6 || st.Down != 1 || st.Early != 1 || st.Filed != 1 || st.Reported != st.Waiting+st.Down+st.Early+st.Filed {
		t.Errorf("the reports do not add up: %+v", st)
	}
}

// Offline, or left to a provider already told, is not the last word when attackers
// use the address again.
func TestUsedAgainIsAskedAgain(t *testing.T) {
	list, sent, looked := listURLhaus(t)
	b := urlBrain(t, "9.9.9.9", "wget "+downURL)
	ctx, now := context.Background(), time.Now()
	ago := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).UTC().Format(time.RFC3339) }
	b.downAuto(true)
	n := b.S.URLInfo[downURL]
	list[downURL] = haus("offline", "false", "null")

	n.Sent, n.Listed, n.Checked, n.Used = ago(130), "offline", ago(120), ago(60)
	if v := downRow(t, b, downURL); v.State != "back" || v.Group != "waiting" {
		t.Fatalf("%+v", v)
	}
	b.downTick(ctx, now)
	b.downTick(ctx, now)
	if len(*looked) != 1 || downRow(t, b, downURL).State != "down" {
		t.Fatalf("%v %s", *looked, downRow(t, b, downURL).State)
	}
	// an archived one is left alone
	n.Listed, n.Checked, n.Filed = "", ago(120), ago(1)
	b.downTick(ctx, now)
	if len(*looked) != 1 {
		t.Fatal("an archived one was followed")
	}
	// the provider was told: asked again when it is used again, and once a week
	n.Sent, n.Filed, n.Listed, n.Larted = "", "", "online", true
	for _, x := range []struct {
		checked, used int
		ask           bool
	}{{30, 40, false}, {30, 2, true}, {8 * 24, 9 * 24, true}, {2, 1, false}} {
		n.Listed, n.Larted, n.Checked, n.Used = "online", true, ago(x.checked), ago(x.used)
		before := len(*looked)
		b.downTick(ctx, now)
		if asked := len(*looked) > before; asked != x.ask {
			t.Errorf("checked %d hours ago, used %d hours ago: asked %v", x.checked, x.used, asked)
		}
	}
	if len(*sent) != 0 {
		t.Error("something was sent", *sent)
	}
}

// A server switched off at once counts only if somebody saw it on after the report:
// the first questions come early.
func TestAFreshReportIsFollowedClosely(t *testing.T) {
	list, _, looked := listURLhaus(t)
	b := urlBrain(t, "9.9.9.9", "wget "+downURL)
	ctx, now := context.Background(), time.Now()
	b.downAuto(true)
	b.downSend(ctx, downURL)
	asked := func(after time.Duration) bool {
		n := len(*looked)
		b.downTick(ctx, now.Add(after))
		return len(*looked) > n
	}
	if asked(30 * time.Minute) {
		t.Error("too soon")
	}
	list[downURL] = haus("online", "false", "null")
	if !asked(61 * time.Minute) {
		t.Fatal("not asked within the first hours")
	}
	b.mu.Lock()
	n := b.S.URLInfo[downURL]
	set := func(sent, checked time.Duration) {
		n.Sent, n.Checked = now.Add(-sent).UTC().Format(time.RFC3339), now.Add(-checked).UTC().Format(time.RFC3339)
	}
	b.mu.Unlock()
	for _, x := range []struct {
		sent, checked time.Duration
		ask           bool
	}{{10 * time.Hour, 5 * time.Hour, false}, {10 * time.Hour, 7 * time.Hour, true}, {80 * time.Hour, 7 * time.Hour, false}, {80 * time.Hour, 25 * time.Hour, true}} {
		set(x.sent, x.checked)
		if got := asked(0); got != x.ask {
			t.Errorf("%+v: asked %v", x, got)
		}
	}
}

// What a service answered is not the same as having sent it something.
func TestShotAnswers(t *testing.T) {
	for _, x := range []struct{ id, note, want string }{
		{"spamhaus", "", ""}, {"spamhaus", "processing", ""}, {"spamhaus", "listed in SBL", "yes"}, {"spamhaus", "looked at, not listed", "no"},
		{"netcraft", "processing", ""}, {"netcraft", "no threats", "no"}, {"netcraft", "malicious", "yes"}, {"netcraft", "suspicious", "yes"}, {"netcraft", "something else", ""},
	} {
		if got := shotAnswer(x.id, x.note); got != x.want {
			t.Errorf("%s %q: %q, want %q", x.id, x.note, got, x.want)
		}
	}
	list, _, _ := listURLhaus(t)
	b := urlBrain(t, "9.9.9.9", "wget "+downURL)
	b.downSend(context.Background(), downURL)
	if s := downRow(t, b, downURL).Shots[0]; s.State != "hit" || s.Answer != "" {
		t.Errorf("%+v", s)
	}
	list[downURL] = haus("online", "false", "null")
	b.downAsk(context.Background(), downURL)
	if s := downRow(t, b, downURL).Shots[0]; s.State != "hit" || s.Answer != "yes" {
		t.Errorf("%+v", s)
	}
}

// "Nothing to do" has no buttons under it.
func TestNothingToDoOffersNothing(t *testing.T) {
	list, _, _ := listURLhaus(t)
	s := shotServices(t)
	b := urlBrain(t, "9.9.9.9", "wget "+downURL)
	b.cfg.SpamhausKey, b.cfg.NetcraftEmail = "secret-key-1234567", "me@example.com"
	list[downURL] = haus("online", "true", "null")
	b.downAsk(context.Background(), downURL)
	v := downRow(t, b, downURL)
	if v.State != "covered" || shotState(v, "spamhaus") != "closed" || shotState(v, "netcraft") != "closed" {
		t.Errorf("%s %+v", v.State, v.Shots)
	}
	if b.downShoot(context.Background(), downURL, "netcraft") != errShot || len(s.got) != 0 {
		t.Error("it went out")
	}
	// one reported here can still go to the others
	b.S.URLInfo[downURL].Sent = time.Now().UTC().Format(time.RFC3339)
	if v := downRow(t, b, downURL); v.State != "up" || shotState(v, "netcraft") != "ready" {
		t.Errorf("%s %+v", v.State, v.Shots)
	}
}

// Services anybody can put a file on are named: their company is who to tell.
func TestDownService(t *testing.T) {
	for u, want := range map[string]string{
		"https://pub-0a1b.r2.dev/x.txt":              "Cloudflare storage",
		"https://plenty-tests-run.loca.lt/x.sh":      "tunnel localtunnel",
		"https://a1b2.ngrok-free.app/x.sh":           "tunnel ngrok",
		"http://bucket.s3.eu-west-1.amazonaws.com/x": "Amazon Web Services storage",
		"http://ec2-1.compute.amazonaws.com/x":       "Amazon Web Services server",
		"https://raw.githubusercontent.com/a/b/i.sh": "GitHub storage",
		"http://203-0-113-9.sslip.io/x.sh":           "alias sslip.io",
		"http://notr2.dev/x.sh":                      "",
		"http://r2.dev.example.com/x.sh":             "",
		downURL:                                      "",
	} {
		s := downService(u)
		got := ""
		switch {
		case s == nil:
		case s.What == "tunnel" || s.What == "alias":
			got = s.What + " " + s.Who
		default:
			got = s.Who + " " + s.What
		}
		if got != want {
			t.Errorf("%s: %q, want %q", u, got, want)
		}
	}
	if downKind("https://pub-0a1b.r2.dev/wp-content/x.sh") != "service" || downKind("http://files.example.com/x.sh") != "odd" {
		t.Error("kinds")
	}
}

// The page gets what it shows; what earlier versions collected has its own address.
func TestLabSendsOnlyWhatItShows(t *testing.T) {
	_, h := labAPIBrain(t)
	var got map[string]json.RawMessage
	json.Unmarshal(do(h, "GET", "/api/lab", basicPW).Body.Bytes(), &got)
	for k := range got {
		switch k {
		case "urls", "stats", "auto", "broken":
		default:
			t.Errorf("the page has no use for %s", k)
		}
	}
	if len(got) != 4 {
		t.Errorf("%d parts", len(got))
	}
	if w := do(h, "GET", "/api/lab/attacks", ""); w.Code != 401 {
		t.Errorf("attacks without a password: %d", w.Code)
	}
	if s := do(h, "GET", "/api/lab/attacks", basicPW).Body.String(); !strings.Contains(s, `"finds":[{`) {
		t.Error(s)
	}
	if w := do(h, "GET", "/public/api/lab/attacks", ""); w.Code != 404 {
		t.Errorf("public: %d", w.Code)
	}
}
