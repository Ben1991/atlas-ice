package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The address for Canarytokens comes from PUBLIC_URL when it is set: the private page
// gets it, the public ones never do.
func TestCanaryPublicURL(t *testing.T) {
	b := testBrain(t)
	get := func(path string) string {
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Body.String()
	}
	base := func() string {
		var v struct{ Base string }
		if err := json.Unmarshal([]byte(get("/api/canary")), &v); err != nil {
			t.Fatal(err)
		}
		return v.Base
	}
	if got := base(); got != "" {
		t.Errorf("without PUBLIC_URL the base is %q", got)
	}
	b.cfg.PublicURL, b.cfg.Public = "https://hook.example.net/ice", true
	if got := base(); got != "https://hook.example.net/ice" {
		t.Errorf("the base is %q", got)
	}
	for _, p := range []string{"/public/api/state", "/public/"} {
		if strings.Contains(get(p), "hook.example.net/ice") {
			t.Errorf("%s shows the public address", p)
		}
	}
	if !settingsKeys["PUBLIC_URL"] {
		t.Error("the dashboard cannot set PUBLIC_URL")
	}
}

// canScript runs the two functions of the page that choose the address.
func canScript(t *testing.T, js string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	page, err := os.ReadFile("public/index.html")
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?m)^const (?:canPrivate|canAddr)=.*$`).FindAllString(string(page), -1)
	if len(src) != 2 {
		t.Fatalf("found %d of the 2 functions in the page", len(src))
	}
	out, err := exec.Command(node, "-e", strings.Join(src, "\n")+"\n"+js).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// Canarytokens calls from the internet: an address of the local network is never offered.
func TestCanaryAddressIsNeverPrivate(t *testing.T) {
	const path = "hook/canary/s3cret"
	for _, c := range []struct{ base, page, want string }{
		{"", "http://192.168.1.20:8090/", ""},
		{"", "http://10.0.0.5:8090/#log", ""},
		{"", "http://172.16.0.1:8090/", ""},
		{"", "http://172.31.255.1:8090/", ""},
		{"", "http://127.0.0.1:8090/", ""},
		{"", "http://localhost:8090/", ""},
		{"", "http://169.254.3.3:8090/", ""},
		{"", "http://100.64.0.9:8090/", ""},
		{"", "http://[::1]:8090/", ""},
		{"", "http://[fd12::1]:8090/", ""},
		{"", "http://[fe80::1]:8090/", ""},
		{"", "http://[::ffff:192.168.1.2]:8090/", ""},
		{"", "http://raspberrypi:8090/", ""},
		{"", "http://ice.local:8090/", ""},
		{"", "http://ice.home.arpa/", ""},
		{"", "https://ice.example.com/atlas-ice/?x=1#log", "https://ice.example.com/atlas-ice/" + path},
		{"", "https://ice.example.com/atlas-ice/index.html", "https://ice.example.com/atlas-ice/" + path},
		{"", "http://203.0.113.7:8090/", "http://203.0.113.7:8090/" + path},
		{"", "http://172.32.0.1/", "http://172.32.0.1/" + path},
		{"", "http://10.example.com/", "http://10.example.com/" + path},
		{"", "http://[2001:db8::7]/", "http://[2001:db8::7]/" + path},
		{"https://ice.example.com", "http://192.168.1.20:8090/", "https://ice.example.com/" + path},
		{"https://ice.example.com:8443/atlas-ice", "http://localhost:8090/", "https://ice.example.com:8443/atlas-ice/" + path},
		{"https://ice.example.com/atlas-ice/", "https://other.example.net/", "https://ice.example.com/atlas-ice/" + path},
		// a private one typed by hand is not offered either
		{"http://192.168.1.20:8090", "https://ice.example.com/", ""},
		{"not an address", "https://ice.example.com/", ""},
	} {
		arg, _ := json.Marshal([]string{path, c.base, c.page})
		if got := canScript(t, "console.log(canAddr(..."+string(arg)+"))"); got != c.want {
			t.Errorf("base %q, page %q: %q, want %q", c.base, c.page, got, c.want)
		}
	}
}
