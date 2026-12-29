package main

import (
	"encoding/json"
	"math"
	"time"
)

// The weather over the city: how many hits came in the last ten minutes, against the
// usual ten minutes of the last day. The page turns it into a clear sky, rain or a storm.
// Only two counts leave the brain, so the public page gets the same.

const (
	rainSlot  = 600 // seconds
	rainSlots = 144 // a day
	rainKnown = 6   // an hour of counts before "usual" means anything
	rainEvery = 10 * time.Second
)

// cityRain counts the hits of the last day, one number for every ten minutes.
type cityRain struct {
	From int64 `json:"from"` // the first slot ever counted
	Slot int64 `json:"slot"` // the last one, in tens of minutes since 1970
	N    []int `json:"n"`    // N[slot % rainSlots]
}

type weatherView struct {
	Now   int     `json:"now"`             // hits in the last ten minutes
	Usual float64 `json:"usual,omitempty"` // in ten minutes, over the last day; missing: not known yet
}

// move goes on to the slot of a moment, and empties the ones nothing was counted in.
func (r *cityRain) move(at int64) {
	s := at / rainSlot
	if len(r.N) != rainSlots { // new, or a broken file
		*r = cityRain{From: s, Slot: s, N: make([]int, rainSlots)}
	}
	for i := max(r.Slot+1, s-rainSlots+1); i <= s; i++ {
		r.N[i%rainSlots] = 0
	}
	r.Slot = max(r.Slot, s)
}

func (r *cityRain) hit(at int64) {
	r.move(at)
	if s := at / rainSlot; s > r.Slot-rainSlots && s >= 0 {
		r.From = min(r.From, s)
		r.N[s%rainSlots]++
	}
}

// view weighs the slot before by the part of it that is still within ten minutes.
func (r *cityRain) view(now int64) weatherView {
	if r.Slot > now/rainSlot+1 { // the clock was put back
		*r = cityRain{}
	}
	r.move(now)
	left := 1 - float64(now%rainSlot)/rainSlot
	v := weatherView{Now: r.N[r.Slot%rainSlots] + int(math.Round(left*float64(r.N[(r.Slot-1)%rainSlots])))}
	n, sum := 0, 0
	for s := max(r.From, r.Slot-rainSlots+1); s < r.Slot; s++ {
		n, sum = n+1, sum+r.N[s%rainSlots]
	}
	if n >= rainKnown {
		v.Usual = math.Round(float64(sum)/float64(n)*10) / 10
	}
	return v
}

// weatherTick runs every second and tells the open pages when the weather changed, at most
// every ten seconds. Call with b.mu held.
func (b *brain) weatherTick(now time.Time) {
	c := b.city
	if now.Sub(c.rainAt) < rainEvery {
		return
	}
	c.rainAt = now
	v := c.Rain.view(now.Unix())
	if j, _ := json.Marshal(v); string(j) != c.rainLast {
		c.rainLast = string(j)
		b.broadcast("weather", v, v)
	}
}
