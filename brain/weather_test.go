package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWeatherAgainstTheUsual(t *testing.T) {
	var r cityRain
	t0 := int64(1_800_000_000) / rainSlot * rainSlot
	if v := r.view(t0); v.Now != 0 || v.Usual != 0 {
		t.Fatalf("empty: %+v", v)
	}
	for s := range int64(12) { // two hours, 10 hits every ten minutes
		for i := range int64(10) {
			r.hit(t0 + s*rainSlot + i)
		}
		if v := r.view(t0 + s*rainSlot + 60); (v.Usual > 0) != (s >= rainKnown) {
			t.Errorf("slot %d: usual %v", s, v.Usual)
		}
	}
	now := t0 + 12*rainSlot
	for range 40 {
		r.hit(now + 299)
	}
	if v := r.view(now + 300); v.Now != 45 || v.Usual != 10 {
		t.Errorf("a wave: %+v, want 45 (40 and half of the 10 before) against 10", v)
	}
	if v := r.view(now + 3*rainSlot); v.Now != 0 {
		t.Errorf("half an hour later it still rains: %+v", v)
	}
	if v := r.view(now + 3*86400); v.Now != 0 || v.Usual != 0 {
		t.Errorf("three days of silence: %+v", v)
	}
}

func TestWeatherOldAndBrokenCounts(t *testing.T) {
	now := int64(1_800_000_000)
	r := cityRain{Slot: 5, N: []int{1, 2}}
	r.hit(now)
	if v := r.view(now); v.Now != 1 {
		t.Errorf("a broken file: %+v", v)
	}
	r.hit(now - 3600) // read back from disk after a newer one
	r.hit(now - 90*86400)
	if v := r.view(now); v.Now != 1 || v.Usual == 0 {
		t.Errorf("late hits: %+v", v)
	}
	r = cityRain{Slot: (now + 30*86400) / rainSlot, N: make([]int, rainSlots)}
	r.view(now)
	r.hit(now)
	if v := r.view(now); v.Now != 1 {
		t.Errorf("the clock was put back: %+v", v)
	}
}

func TestWeatherReachesBothPages(t *testing.T) {
	b := testBrain(t)
	b.geo["198.51.100.77"] = Geo{CC: "US", Name: "United States"}
	b.S.Countries = map[string]*Country{}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.event(2, "198.51.100.77", "found the open Redis")
	b.event(3, "198.51.100.77", "banned") // ours, not a hit
	priv, pub := make(chan []byte, 8), make(chan []byte, 8)
	b.clients[priv], b.publicClients[pub] = true, true
	now := time.Now()
	b.weatherTick(now)
	b.weatherTick(now.Add(time.Second))
	for _, c := range []chan []byte{priv, pub} {
		if len(c) != 1 {
			t.Fatalf("%d messages, want 1", len(c))
		}
		if m := string(<-c); !strings.HasPrefix(m, "event: weather\n") || !strings.Contains(m, `"now":1`) {
			t.Errorf("the page got %q", m)
		}
	}
	for _, public := range []bool{true, false} {
		if j, _ := json.Marshal(b.cityView(public)); !strings.Contains(string(j), `"weather":{"now":1`) {
			t.Errorf("no weather in the city (public %v)", public)
		}
	}
}
