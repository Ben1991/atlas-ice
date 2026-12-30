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

const apache404 = `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr>
<address>Apache/2.4.52 (Ubuntu) Server at victim.example Port 80</address>
</body></html>
`

func webAsk(h http.Handler, method, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "victim.example"
	r.RemoteAddr = "203.0.113.9:4444"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestNotFoundIsApaches(t *testing.T) {
	t.Setenv("GALAH_URL", "")
	t.Setenv("GOPOT_URL", "")
	h := webLures(map[string]bool{})
	for _, p := range []string{"/nothing-here", "/favicon.ico"} {
		w := webAsk(h, "GET", p)
		if w.Code != 404 || w.Body.String() != apache404 || w.Header().Get("Content-Type") != "text/html; charset=iso-8859-1" || w.Header().Get("X-Content-Type-Options") != "" {
			t.Errorf("%s: %d %v %q", p, w.Code, w.Header(), w.Body)
		}
	}
	r := httptest.NewRequest("GET", "/x", nil)
	r.Host = "<b>:81"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "Server at &lt;b&gt; Port 81<") {
		t.Errorf("%q", w.Body)
	}
}

// The requests every scanner sends cost no AI call.
func TestCommonRequestsAreFixed(t *testing.T) {
	gs, got := fakeCompanion(t)
	t.Setenv("GALAH_URL", gs.URL)
	h := webLures(map[string]bool{"bait": true})
	for _, c := range []struct {
		method, path string
		code         int
		want         string
	}{
		{"GET", "/favicon.ico", 404, "Not Found"},
		{"GET", "/admin/v2/clusters", 200, `["` + MachineHostname + `"]`},
		{"GET", "/console/login/LoginForm.jsp", 200, "WebLogic"},
		{"PRI", "/%2A", 400, "<title>400 Bad Request</title>"},
		{"GET", "/phpinfo.php", 200, "Linux " + MachineHostname + " " + MachineKernel},
		{"GET", "/phpinfo.php", 200, "Spr1ngtime!2024"},
	} {
		w := webAsk(h, c.method, c.path)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) || w.Header().Get("Server") != webServer {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Body)
		}
	}
	select {
	case r := <-got:
		t.Fatalf("%s went to the model", r.URL)
	default:
	}
	if w := webAsk(webLures(map[string]bool{}), "GET", "/phpinfo.php"); strings.Contains(w.Body.String(), "Spr1ngtime") {
		t.Error("the bait password is out though the bait files are off")
	}
}

// Every way the model has of saying nothing becomes the one page of Apache.
func TestTheModelsNotFoundIsApaches(t *testing.T) {
	for body, lost := range map[string]bool{
		"": true, " \n": true, "<html><head><title>404 Not Found</title></head><body>x</body></html>": true,
		"<!DOCTYPE html><html><body><h1>Not Found</h1><p>The requested URL /a was not found.</p></body></html>":                              true,
		"H4sIAAAAAAAC/0tMzs4vSizIyC9SKE7MKitUKEpNSyxKSS0uKVZITCrJzMlPzFNIzs8rSc0rUcjKT1XIL0pJzc8pSqxVKEnMTErMU0jLLFZKK0osSy1Kzs8tKMlMT1ZQy8": true,
		"<html><title>Login</title><h1>Backup Office</h1></html>":                                                                            false, `{"status":"ok"}`: false,
		strings.Repeat("a", modelPeek+10): false,
	} {
		gs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Invented", "1")
			io.WriteString(w, body)
		}))
		t.Setenv("GALAH_URL", gs.URL)
		srv := httptest.NewServer(webLures(map[string]bool{}))
		req, _ := http.NewRequest("GET", srv.URL+"/some/path", nil)
		req.Host = "victim.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if lost && (resp.StatusCode != 404 || string(b) != apache404 || resp.Header.Get("X-Invented") != "") {
			t.Errorf("%.60q: %d %q", body, resp.StatusCode, b)
		}
		if !lost && (resp.StatusCode != 200 || string(b) != body) {
			t.Errorf("%.60q was changed: %d %.80q", body, resp.StatusCode, b)
		}
		srv.Close()
		gs.Close()
	}
}

func TestADeadCompanionShowsApachesPage(t *testing.T) {
	gs := httptest.NewServer(http.NotFoundHandler())
	gs.Close()
	t.Setenv("GALAH_URL", gs.URL)
	if w := webAsk(webLures(map[string]bool{}), "GET", "/some/path"); w.Code != 404 || w.Body.String() != apache404 {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

// The HTTP/2 greeting as it comes over the wire.
func TestHTTP2GreetingOnTheWire(t *testing.T) {
	t.Setenv("GALAH_URL", "")
	srv := httptest.NewServer(webLures(map[string]bool{}))
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	b, err := io.ReadAll(c) // the server hangs up by itself
	if err != nil || !strings.Contains(string(b), " 400 Bad Request\r\n") || !strings.Contains(string(b), "Server: "+webServer) || !strings.Contains(string(b), "<h1>Bad Request</h1>") {
		t.Fatalf("%v %q", err, b)
	}
}
