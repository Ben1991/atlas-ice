package main

import (
	"testing"
	"time"
)

func TestTimelapseStartsAtFirstEvent(t *testing.T) {
	b := testBrain(t)
	now := float64(time.Now().Unix())
	b.tl = []tlPoint{{now - 3600, 1, 2, 1}, {now - 60, 1, 2, 2}}
	if from := b.tlView()["from"].(int64); from != int64(now)-3600 {
		t.Fatalf("from = %d, want the first event %d", from, int64(now)-3600)
	}
	b.tl = nil
	if from := b.tlView()["from"].(int64); from < int64(now)-7*86400-1 || from > int64(now)-7*86400+1 {
		t.Fatalf("empty: from = %d, want 7 days ago", from)
	}
}

// With no answer from the geolocation service the attack still happened: the charts count
// it, the globe leaves it out.
func TestAttacksWithoutPositionStillCount(t *testing.T) {
	b := testBrain(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	lat, lon := 50.0, 8.0
	b.geo["198.51.100.1"] = Geo{CC: "DE", Name: "Germany", Lat: &lat, Lon: &lon}
	b.emit(Event{Stage: 1, IP: "198.51.100.1", Msg: "trapped"})
	b.emit(Event{Stage: 1, IP: "198.51.100.2", Msg: "trapped"})
	b.emit(Event{Stage: 3, IP: "198.51.100.2", Msg: "reported", Kind: "report"})
	b.tlSave()
	b.tl = nil
	b.tlLoad()
	v := b.tlView()
	placed, lost := v["events"].([]tlPoint), v["unplaced"].([]tlPoint)
	if len(placed) != 1 || placed[0][1] != 50 {
		t.Fatalf("on the globe: %v, want only the attack with a position", placed)
	}
	if len(lost) != 1 || lost[0][3] != 1 || lost[0][1] != 0 || lost[0][2] != 0 {
		t.Fatalf("without a position: %v, want one attack of stage 1", lost)
	}
}
