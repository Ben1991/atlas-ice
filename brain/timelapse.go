package main

// Time-lapse: up to the last 7 days of attacks. The globe replays the ones that have a
// position; the charts count them all.
// Kept in its own file (timelapse.json) so state.json stays small.

import (
	"math"
	"path/filepath"
	"time"
)

const tlKeep = 7 * 24 * time.Hour
const tlMax = 40000

// one point: unix seconds, latitude, longitude, stage
type tlPoint [4]float64

// noPlace is the latitude kept for an attack whose position is unknown: the lookup failed,
// is turned off, or the address is a private one.
const noPlace = 999

func (b *brain) tlRecord(ev Event) {
	r := func(x float64) float64 { return math.Round(x*10) / 10 }
	p := tlPoint{float64(time.Now().Unix()), noPlace, 0, float64(ev.Stage)}
	if ev.Lat != nil && ev.Lon != nil {
		p[1], p[2] = r(*ev.Lat), r(*ev.Lon)
	}
	b.tl = append(b.tl, p)
	if len(b.tl) > tlMax {
		b.tl = b.tl[len(b.tl)-tlMax:]
	}
}

func (b *brain) tlTrim() {
	cut := float64(time.Now().Add(-tlKeep).Unix())
	i := 0
	for i < len(b.tl) && b.tl[i][0] < cut {
		i++
	}
	b.tl = b.tl[i:]
}

func (b *brain) tlView() map[string]any {
	b.tlTrim()
	now := time.Now().Unix()
	from := now - int64(tlKeep.Seconds())
	placed, lost := make([]tlPoint, 0, len(b.tl)), []tlPoint{}
	for _, p := range b.tl {
		if p[1] == noPlace {
			p[1] = 0
			lost = append(lost, p)
		} else {
			placed = append(placed, p)
		}
	}
	if len(placed) > 0 && int64(placed[0][0]) > from {
		from = int64(placed[0][0]) // start at the first attack: a young node has only hours of data
	}
	return map[string]any{"from": from, "to": now, "events": placed, "unplaced": lost,
		"home": map[string]any{"lat": b.cfg.HomeLat, "lon": b.cfg.HomeLon, "name": b.cfg.NodeName}}
}

func (b *brain) tlLoad() { readJSON(filepath.Join(b.cfg.DataDir, "timelapse.json"), &b.tl) }
func (b *brain) tlSave() { b.tlTrim(); writeJSON(filepath.Join(b.cfg.DataDir, "timelapse.json"), b.tl) }
