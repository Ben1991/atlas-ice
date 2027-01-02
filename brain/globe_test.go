package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGlobeDots(t *testing.T) {
	for i, f := range []int{66, 90, 132, 174} {
		raw, err := globeFS.ReadFile(fmt.Sprintf("public/globe/%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			F         int
			CC, Names []string
			Runs      []int
			Ex        []float64
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		// 255 is the "no country" slot of the page's colour table
		if d.F != f || d.F%3 != 0 || len(d.CC) != len(d.Names) || len(d.CC) > 255 || len(d.Runs)%3 != 0 || len(d.Ex)%3 != 0 {
			t.Fatalf("list %d: f %d, %d codes, %d names, %d runs, %d extra", i, d.F, len(d.CC), len(d.Names), len(d.Runs), len(d.Ex))
		}
		dots, end := map[int]int{}, 0
		for r := 0; r < len(d.Runs); r += 3 {
			if d.Runs[r] < 0 || d.Runs[r+1] < 1 || d.Runs[r+2] >= len(d.CC) {
				t.Fatalf("list %d, run %d: %v", i, r, d.Runs[r:r+3])
			}
			end += d.Runs[r] + d.Runs[r+1]
			dots[d.Runs[r+2]] += d.Runs[r+1]
		}
		if end > 10*f*f+2 {
			t.Errorf("list %d runs past the end of the grid", i)
		}
		for k := 0; k < len(d.Ex); k += 3 {
			dots[int(d.Ex[k+2])]++
		}
		seen := map[string]bool{}
		for c, cc := range d.CC {
			if len(cc) != 2 || cc != strings.ToUpper(cc) || seen[cc] || d.Names[c] == "" {
				t.Errorf("list %d: bad or repeated code %q (%s)", i, cc, d.Names[c])
			}
			seen[cc] = true
			if dots[c] == 0 {
				t.Errorf("list %d: %s has no dot", i, cc)
			}
		}
	}
}

func TestGlobeRoutes(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashUser, b.cfg.DashPass = "admin", "secret"
	get := func(path string, auth bool) int {
		r := httptest.NewRequest("GET", path, nil)
		if auth {
			r.SetBasicAuth("admin", "secret")
		}
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		path   string
		auth   bool
		public bool
		want   int
	}{
		{"/globe/0.json", true, false, 200}, {"/globe/3.json", true, false, 200}, {"/globe/0.json", false, false, 401},
		{"/globe/shapes.json", true, false, 200}, {"/globe/shapes.json", false, false, 401}, {"/public/globe/shapes.json", false, true, 200},
		{"/globe/4.json", true, false, 404}, {"/globe/x/0.json", true, false, 404}, {"/globe/", true, false, 404},
		{"/public/globe/0.json", false, true, 200}, {"/public/globe/9.json", false, true, 404}, {"/public/globe/0.json", false, false, 404},
	} {
		b.cfg.Public = c.public
		if got := get(c.path, c.auth); got != c.want {
			t.Errorf("%s (auth %v, public %v): %d, want %d", c.path, c.auth, c.public, got, c.want)
		}
	}
}

// The outlines of "Where they come from" are made from the lists of the globe by
// scripts/gen-outlines.mjs: every country of the globe must have one.
func TestCountryOutlines(t *testing.T) {
	raw, err := globeFS.ReadFile("public/globe/shapes.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 120<<10 {
		t.Errorf("%d bytes: every visitor of the dashboard loads this file", len(raw))
	}
	shapes := map[string][6]any{} // lat, lon, width, height, step, dots
	if err := json.Unmarshal(raw, &shapes); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		list, _ := globeFS.ReadFile(fmt.Sprintf("public/globe/%d.json", i))
		var d struct{ CC []string }
		if err := json.Unmarshal(list, &d); err != nil {
			t.Fatal(err)
		}
		for _, cc := range d.CC {
			if _, ok := shapes[cc]; !ok {
				t.Errorf("%s is on the globe and has no outline", cc)
			}
		}
	}
	drawn := 0
	for cc, s := range shapes {
		num := func(i int) float64 { f, _ := s[i].(float64); return f }
		text, _ := s[5].(string)
		dots, err := base64.StdEncoding.DecodeString(text)
		if err != nil || len(dots)%2 != 0 || num(0) < -90 || num(0) > 90 || num(1) < -180 || num(1) > 180 {
			t.Errorf("%s: %d bytes of dots at %v,%v (%v)", cc, len(dots), num(0), num(1), err)
			continue
		}
		if len(dots) == 0 {
			continue // a city state or a small island: the page shows a point
		}
		drawn++
		if max(num(2), num(3)) != 1 || min(num(2), num(3)) <= 0 || num(4) <= 0 || len(dots) < 12 {
			t.Errorf("%s: %v by %v, step %v, %d dots", cc, num(2), num(3), num(4), len(dots)/2)
		}
	}
	if drawn < 150 {
		t.Errorf("only %d countries have a shape", drawn)
	}
	// one that crosses the date line must not come out as a stripe around the world
	if ru := shapes["RU"]; ru[1].(float64) < 60 || ru[1].(float64) > 130 || ru[3].(float64) < 0.3 {
		t.Errorf("Russia: %v", ru[:5])
	}
}

func TestOriginPanel(t *testing.T) {
	page := string(indexHTML)
	for _, want := range []string{
		`id="cWays" role="group" aria-label="Countries, the busiest first"`, // the list is buttons, in a named group
		`<canvas id="cArt" aria-hidden="true">`,                             // the drawing repeats what the text next to it says
		`fetch('globe/shapes.json')`,                                        // relative: the public page has its own copy
		`if(STILL)return originLand(`,                                       // reduced motion: no pulse, the country just appears
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page misses %s", want)
		}
	}
}
