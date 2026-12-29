package main

// ICE City: every address that ever hit a trap owns a building, and every hit adds
// to its height. The events on disk go back 90 days and the bestiary keeps 300 cards,
// so the city has a small memory of its own (city.json).
//
// The plan is made here, not in the page: a building gets its lot when it first shows
// up and keeps it, so the city looks the same to everyone and nobody ever moves house.
// Lots are 4 by 4 in a block, a block belongs to one country, and the 3 by 3 blocks in
// the middle belong to ATLAS//ICE.

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	cityMax       = 8000 // buildings; past this the small ones nobody visits are pulled down
	cityRoom      = 400  // how many go at a time
	cityReach     = 30   // blocks from the middle to the edge of the map
	cityLots      = 16   // per block
	cityDoorsMax  = 5000
	citySaveEvery = 5 * time.Minute
	cityPubEvery  = 10 * time.Second
)

type cityBlock struct {
	X  int    `json:"x"`
	Y  int    `json:"y"`
	CC string `json:"c"`
}

type cityHome struct {
	X       int    `json:"x"`
	Y       int    `json:"y"`
	Lot     int    `json:"n"`
	CC      string `json:"c"`
	Door    int    `json:"d"`
	Species string `json:"s,omitempty"`
	First   int64  `json:"f"`
	Last    int64  `json:"l"`
	Hits    int    `json:"h"`
	Banned  int64  `json:"b,omitempty"` // when the ban that holds now began
}

type city struct {
	At     string               `json:"at"`     // when it was saved: later events are read back from disk
	Lands  []string             `json:"lands"`  // countries in order of arrival, which decides where a district starts
	Blocks []cityBlock          `json:"blocks"` // in the order they were laid
	Homes  map[string]*cityHome `json:"homes"`
	Floors []map[string]int64   `json:"floors,omitempty"` // when each address was last on a floor of the tower (floors.go)
	Rain   cityRain             `json:"rain"`             // hits by ten minutes, for the weather

	doors map[string]int // the trap an address just knocked on, until its event comes
	lots  map[[3]int]bool
	dirty bool
	saved time.Time
	pub   []byte // the public answer, made at most every cityPubEvery
	pubAt time.Time

	rainAt   time.Time // when the weather was last looked at
	rainLast string    // what the open pages were told
}

var cityDoors = []string{"Mail", "Databases", "Remote shell", "Web and AI", "Files", "Wallets"}

const cityShell = 2

var cityTrapDoor = map[string]int{
	"smtp": 0, "pop3": 0, "imap": 0,
	"es": 1, "redis": 1, "vector": 1, "pulsar": 1,
	"ssh": cityShell, "telnet": cityShell, "tarpit": cityShell, "adb": cityShell, "docker": cityShell,
	"galah": 3, "gopot": 3, "web": 3, "weblogic": 3, "wp": 3, "maze": 3, "bait": 3, "ollama": 3,
	"gateway": 3, "agentbait": 3, "canary": 3, "burner": 3, "mcp": 3,
	"ftp": 4,
	"btc": 5, "eth": 5,
}

// The events on disk do not say which trap they came from, but their words do.
// The first match wins; whatever is left was typed in the shell.
var cityMsgDoor = []struct {
	re   *regexp.Regexp
	door int
}{
	{regexp.MustCompile(`^(\$ |router# |tries login|direct command|docker exec|went for .* in the shell$)|fake (Docker|ADB|shell)`), cityShell},
	{regexp.MustCompile(`^(SMTP|POP3|IMAP) |fake (SMTP|POP3|IMAP|mailbox)|relay spam|dropped spam|canned inbox|^ran VRFY`), 0},
	{regexp.MustCompile(`^FTP |fake FTP|FTP tarpit|over FTP`), 4},
	{regexp.MustCompile(`Elasticsearch|^deleted the index|Redis|vector (database|collection)|Pulsar`), 1},
	{regexp.MustCompile(`Ethereum|Bitcoin|the wallet`), 5},
	{regexp.MustCompile(`LLM honeypot|go-pot|Ollama|fake GPU|AI gateway|AI agent|AI key|advertised API|WebLogic|WordPress|infinite archive|in the maze|^grabbed the bait|MCP server`), 3},
}

func cityDoorOf(msg string) int {
	for _, m := range cityMsgDoor {
		if m.re.MatchString(msg) {
			return m.door
		}
	}
	return cityShell
}

// cityHits tells a hit from the rest of the feed: bans and reports are ours, and a
// session that ends is not one more attack.
func cityHits(ev Event) bool {
	return ev.Kind == "" && (ev.Stage == 1 || ev.Stage == 2) &&
		!strings.HasPrefix(ev.Msg, "fake shell session closed") && !strings.HasPrefix(ev.Msg, "broke free")
}

// ---------- the plan ----------

func (c *city) init() {
	if c.Homes == nil {
		c.Homes = map[string]*cityHome{}
	}
	c.doors, c.lots = map[string]int{}, map[[3]int]bool{}
	for ip, h := range c.Homes {
		if h == nil || h.Lot < 0 || h.Lot >= cityLots {
			delete(c.Homes, ip)
			continue
		}
		c.lots[[3]int{h.X, h.Y, h.Lot}] = true
	}
}

// lotOrder spreads the first buildings of a block instead of filling it row by row.
func lotOrder(x, y, i int) int {
	return (i*7 + (x*5+y*11)%cityLots + cityLots) % cityLots
}

func (c *city) freeLot(b cityBlock) (int, bool) {
	for i := range cityLots {
		if l := lotOrder(b.X, b.Y, i); !c.lots[[3]int{b.X, b.Y, l}] {
			return l, true
		}
	}
	return 0, false
}

// newBlock lays a block for a country: next to the ones it has, or for a new country
// around a point of a sunflower spiral, so the big early ones end up near the middle.
func (c *city) newBlock(cc string) (cityBlock, bool) {
	owner := map[[2]int]string{}
	var mx, my float64
	n := 0
	for _, b := range c.Blocks {
		owner[[2]int{b.X, b.Y}] = b.CC
		if b.CC == cc {
			mx, my, n = mx+float64(b.X), my+float64(b.Y), n+1
		}
	}
	land := slices.Index(c.Lands, cc)
	if land < 0 {
		land = len(c.Lands)
		c.Lands = append(c.Lands, cc)
	}
	pull := .5
	if n > 0 {
		mx, my = mx/float64(n), my/float64(n)
	} else {
		a, r := float64(land)*2.39996, 2.6+math.Sqrt(float64(land))*1.05
		mx, my, pull = math.Cos(a)*r, math.Sin(a)*r, .12
	}
	best, out, ok := math.Inf(1), cityBlock{CC: cc}, false
	for x := -cityReach; x <= cityReach; x++ {
		for y := -cityReach; y <= cityReach; y++ {
			if x >= -1 && x <= 1 && y >= -1 && y <= 1 || owner[[2]int{x, y}] != "" {
				continue
			}
			s := math.Hypot(float64(x)-mx, float64(y)-my) + math.Hypot(float64(x), float64(y))*pull
			if n > 0 && owner[[2]int{x + 1, y}] != cc && owner[[2]int{x - 1, y}] != cc &&
				owner[[2]int{x, y + 1}] != cc && owner[[2]int{x, y - 1}] != cc {
				s += 3
			}
			if s < best {
				best, out.X, out.Y, ok = s, x, y, true
			}
		}
	}
	if ok {
		c.Blocks = append(c.Blocks, out)
	}
	return out, ok
}

// settle gives a newcomer a lot in its country's district.
func (c *city) settle(ip, cc string) *cityHome {
	if len(c.Homes) >= cityMax {
		c.demolish(cityRoom)
	}
	for _, b := range c.Blocks {
		if b.CC != cc {
			continue
		}
		if l, ok := c.freeLot(b); ok {
			return c.build(ip, b, l)
		}
	}
	b, ok := c.newBlock(cc)
	if !ok {
		return nil
	}
	l, _ := c.freeLot(b)
	return c.build(ip, b, l)
}

func (c *city) build(ip string, b cityBlock, lot int) *cityHome {
	h := &cityHome{X: b.X, Y: b.Y, Lot: lot, CC: b.CC}
	c.Homes[ip] = h
	c.lots[[3]int{b.X, b.Y, lot}] = true
	return h
}

// demolish pulls down the n buildings least worth keeping: every doubling of the hits
// is worth a week, so a one-hit visitor goes long before a tower does. Their lots, and
// the blocks left empty, are free for the next ones.
func (c *city) demolish(n int) {
	type old struct {
		ip    string
		worth float64
	}
	all := make([]old, 0, len(c.Homes))
	for ip, h := range c.Homes {
		all = append(all, old{ip, float64(h.Last) + 7*86400*math.Log2(float64(max(h.Hits, 1)))})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].worth < all[j].worth || all[i].worth == all[j].worth && all[i].ip < all[j].ip
	})
	for _, o := range all[:min(n, len(all))] {
		h := c.Homes[o.ip]
		delete(c.lots, [3]int{h.X, h.Y, h.Lot})
		delete(c.Homes, o.ip)
	}
	lived := map[[2]int]bool{}
	for _, h := range c.Homes {
		lived[[2]int{h.X, h.Y}] = true
	}
	c.Blocks = slices.DeleteFunc(c.Blocks, func(b cityBlock) bool { return !lived[[2]int{b.X, b.Y}] })
}

// hit adds one hit to a building, or builds it.
func (c *city) hit(ip, cc string, door int, at int64) *cityHome {
	if cc == "" {
		cc = "??"
	}
	h := c.Homes[ip]
	if h == nil {
		if h = c.settle(ip, cc); h == nil {
			return nil
		}
		h.Door, h.First, h.Last = door, at, at
	}
	h.Hits++
	c.Rain.hit(at)
	h.First, h.Last = min(h.First, at), max(h.Last, at)
	c.dirty = true
	return h
}

// ---------- events ----------

// cityKnock remembers which trap an address is at: the event that follows does not say.
// Call with b.mu held.
func (b *brain) cityKnock(ip, trap string) {
	d, ok := cityTrapDoor[trap]
	if !ok || b.city.Homes[ip] != nil {
		return
	}
	if len(b.city.doors) >= cityDoorsMax {
		clear(b.city.doors)
	}
	b.city.doors[ip] = d
}

// cityEvent grows the building of whoever is behind an event, and tells the open pages.
// Call with b.mu held.
func (b *brain) cityEvent(ev Event) {
	if !cityHits(ev) || b.allowed(ev.IP) {
		return
	}
	door, ok := b.city.doors[ev.IP]
	if !ok {
		door = cityDoorOf(ev.Msg)
	}
	delete(b.city.doors, ev.IP)
	h := b.city.hit(ev.IP, ev.CC, door, time.Now().Unix())
	if h == nil {
		return
	}
	if p := b.S.Profiles[ev.IP]; p != nil && p.Species != "" {
		h.Species = p.Species
	}
	b.broadcast("city", cityRow(ev.IP, h, false), cityRow(ev.IP, h, true))
}

// cityBackfill reads back the events the saved city has not seen: all of them the first
// time, those of the last minutes after a crash. Call after the allowlist is loaded.
func (b *brain) cityBackfill() {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, self := b.city, b.selfCheck()
	newTower, week := c.Floors == nil, time.Now().Add(-floorWeek).UTC().Format(time.RFC3339)
	days := b.hist.days()
	slices.Reverse(days)
	for _, d := range days {
		if len(c.At) >= 10 && d < c.At[:10] && !(newTower && d >= week[:10]) {
			continue
		}
		f, err := os.Open(filepath.Join(b.hist.dir, d+".jsonl"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) != nil || self(ev.IP) || b.allowed(ev.IP) {
				continue
			}
			t, err := time.Parse(time.RFC3339, ev.T)
			if err == nil && ev.T > week && (newTower || ev.T > c.At) {
				b.floorEvent(ev, t)
			}
			if err == nil && ev.T > c.At && cityHits(ev) {
				c.hit(ev.IP, ev.CC, cityDoorOf(ev.Msg), t.Unix())
			}
		}
		f.Close()
	}
	b.citySpecies()
}

// citySpecies copies the species the bestiary knows, before it forgets the card.
func (b *brain) citySpecies() {
	for ip, p := range b.S.Profiles {
		if h := b.city.Homes[ip]; h != nil && p.Species != "" && h.Species != p.Species {
			h.Species, b.city.dirty = p.Species, true
		}
	}
}

func (b *brain) cityLoad() {
	b.city = &city{}
	readJSON(filepath.Join(b.cfg.DataDir, "city.json"), b.city)
	b.city.init()
}

// citySave writes the city now and then: it is the largest of the files, and what a
// crash would lose is read back from the events.
func (b *brain) citySave(force bool) {
	b.citySpecies()
	if !b.city.dirty || !force && time.Since(b.city.saved) < citySaveEvery {
		return
	}
	b.city.At = time.Now().UTC().Format(time.RFC3339)
	b.city.dirty, b.city.saved = false, time.Now()
	writeJSON(filepath.Join(b.cfg.DataDir, "city.json"), b.city)
}

// ---------- what the page gets ----------

// cityRow is one building: block x and y, lot, country, door, type, first and last hit,
// hits, start of the ban or 0; then, on the private page only, the address and the name on its card. The public
// row has times to the minute and nothing made from the address.
func cityRow(ip string, h *cityHome, public bool) []any {
	first, last, banned := h.First, h.Last, h.Banned
	if public {
		first, last, banned = first/60*60, last/60*60, banned/60*60
	}
	row := []any{h.X, h.Y, h.Lot, h.CC, h.Door, cityType(h.Species), first, last, h.Hits, banned}
	if public {
		return row
	}
	return append(row, ip, cityName(ip, h.Species))
}

// cityName is the name on a card, for somebody the bestiary does not know too.
func cityName(ip, species string) string {
	name := cardName(ip, species)
	if species == "" {
		name = strings.Replace(name, speciesByID("").Name, "Stranger", 1)
	}
	return name
}

// cityType is 0 for not known yet, then the bestiary in order.
func cityType(sp string) int {
	return slices.IndexFunc(species, func(d speciesDef) bool { return d.ID == sp }) + 1
}

// The bestiary has too many species for one legend: the city colours them by family.
var cityGroups = []string{"Not known yet", "Door knockers", "Password guessers", "Scouts", "Squatters", "Malware crews", "Thieves", "Humans and AI"}

var cityGroup = map[string]int{
	"knocker": 1, "sleeper": 1, "crawler": 1,
	"sprayer": 2, "hammer": 2,
	"recon":    3,
	"squatter": 4, "eraser": 4,
	"dropper": 5, "botnet": 5, "miner": 5, "hijacker": 5,
	"thief": 6, "sessions": 6, "secrets": 6, "llmjacker": 6, "raider": 6, "heist": 6, "ransom": 6,
	"human": 7, "aiop": 7, "agent": 7, "prompt": 7,
}

// cityView must be called with b.mu held.
func (b *brain) cityView(public bool) map[string]any {
	b.citySpecies()
	now := time.Now().Unix()
	since, rows := now, make([][]any, 0, len(b.city.Homes))
	for ip, h := range b.city.Homes {
		if b.allowed(ip) { // allowed after it was seen
			continue
		}
		since = min(since, h.First)
		rows = append(rows, cityRow(ip, h, public))
	}
	sort.Slice(rows, func(i, j int) bool { // the order of a map would change at every request
		a, z := rows[i], rows[j]
		for k := range 3 {
			if a[k] != z[k] {
				return a[k].(int) < z[k].(int)
			}
		}
		return false
	})
	types := [][]any{{cityGroups[0], 0}}
	for _, s := range species {
		types = append(types, []any{s.Name, cityGroup[s.ID]})
	}
	v := map[string]any{"now": now, "since": since / 60 * 60, "public": public, "doors": cityDoors,
		"groups": cityGroups, "types": types, "homes": rows, "ice": b.iceView(public, time.Now()),
		"weather": b.city.Rain.view(now)}
	if !public {
		v["floors"] = b.floorsView(time.Now())
	}
	return v
}

func (b *brain) cityAPI(public bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		var j []byte
		if public && time.Since(b.city.pubAt) < cityPubEvery {
			j = b.city.pub
		} else if j, _ = json.Marshal(b.cityView(public)); public {
			b.city.pub, b.city.pubAt = j, time.Now()
		}
		b.mu.Unlock()
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.Header().Set("vary", "accept-encoding")
		if !strings.Contains(r.Header.Get("accept-encoding"), "gzip") {
			w.Write(j)
			return
		}
		w.Header().Set("content-encoding", "gzip")
		z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		z.Write(j)
		z.Close()
	}
}
