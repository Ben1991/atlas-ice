package main

// Events for a SIEM: every attack and every ban, one JSON object per line, in one file
// per UTC day in DATA_DIR/siem. Off by default (SIEM_EXPORT). An agent on the server
// (Azure Monitor Agent, Elastic Agent, a Splunk forwarder…) reads the files, so no
// credential of the SIEM has to live next to the traps. See docs/manual/siem.md.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const siemDays = 7 // an agent that was down for a few days still finds everything

// ---------- where an event comes from ----------

// evSource is the decoy an event comes from and what was done there.
type evSource struct {
	decoy, action string
	port          int
}

// from says where the events that follow come from, until the returned func is called.
// Call with b.mu held, and restore before unlocking: defer b.from("es", "delete")()
// after the deferred unlock.
func (b *brain) from(decoy, action string) func() {
	return b.fromPort(decoy, action, b.decoyPort(decoy))
}

func (b *brain) fromPort(decoy, action string, port int) func() {
	old := b.src
	b.src = evSource{decoy, action, port}
	return func() { b.src = old }
}

// decoyPort is the port the attacker reached, 0 when it cannot be told: the web decoys
// answer on their own port and behind the real web server too.
func (b *brain) decoyPort(decoy string) int {
	switch decoy {
	case "ssh":
		return b.cfg.ShellPort
	case "telnet":
		return b.cfg.TelnetPort
	}
	return b.cfg.Ports[decoy]
}

func decoyPorts() map[string]int {
	return map[string]int{
		"tarpit": envInt("TARPIT_PORT", 0), "mcp": envInt("MCP_PORT", 8000),
		"es": envInt("LURE_ES_PORT", 9200), "eth": envInt("LURE_ETH_PORT", 8545), "redis": envInt("LURE_REDIS_PORT", 6379),
		"ollama": envInt("LURE_OLLAMA_PORT", 11434), "vector": envInt("LURE_VECTOR_PORT", 6333), "docker": envInt("LURE_DOCKER_PORT", 2375),
		"weblogic": envInt("LURE_WEBLOGIC_PORT", 7001), "pulsar": envInt("LURE_PULSAR_PORT", 8080), "btc": envInt("LURE_BTC_PORT", 8332),
		"adb": envInt("LURE_ADB_PORT", 5555),
		// reached on the real port, which a redirect sends to the decoy's own
		"smtp": 25, "pop3": 110, "imap": 143, "ftp": 21,
	}
}

// ---------- severity ----------

type siemLevel struct {
	name string
	ecs  int // the numbers Elastic uses for the same words
}

var (
	siemLow    = siemLevel{"Low", 21}    // only looked, or our own ban
	siemMedium = siemLevel{"Medium", 47} // tried passwords, took or read fake data, typed commands
	siemHigh   = siemLevel{"High", 73}   // tried to do damage, or to use what it stole
)

var siemLowActions = words("connect probe list first pages health vrfy")

var siemHighActions = words(`es/delete es/write es/ransom redis/ransom redis/config redis/payload redis/set redis/write redis/del
	redis/flush redis/module eth/unlock eth/heist gateway/key docker/create docker/start docker/exec docker/delete vector/delete
	weblogic/exploit pulsar/upload pulsar/delete pulsar/write btc/heist btc/unlock btc/wallet smtp/relay imap/append ftp/put ftp/del
	ftp/mkdir adb/exec adb/push galah/exploit gopot/create_file gopot/create_directory gopot/create_directory_recursive gopot/remove
	gopot/remove_all gopot/rename gopot/truncate`)

// commands that change the machine or bring something in; the others only look around
var reSiemHarm = regexp.MustCompile(`(?i)\b(wget|curl|tftp|ftpget|scp|crontab|authorized_keys|useradd|adduser|usermod|chpasswd|passwd\s+\w|chattr|iptables|ufw|pkill|killall|nohup|insmod|shred|mkfs)\b|\brm\s+-|\bsystemctl\s+(stop|disable|enable|mask)|\bchmod\s+(\+x|[0-7]*7)|\bbase64\s+(-d|--decode)|/dev/tcp/|\bhistory\s+-c`)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func siemSeverity(ev Event) siemLevel {
	switch {
	case ev.Kind == "canary" || ev.Kind == "thread": // used something it stole from us
		return siemHigh
	case ev.Stage != 2:
		return siemLow
	case siemHighActions[ev.Decoy+"/"+ev.Action], ev.Action == "command" && reSiemHarm.MatchString(ev.Msg):
		return siemHigh
	case siemLowActions[ev.Action]:
		return siemLow
	}
	return siemMedium
}

// ---------- the two formats ----------

func siemFormat(v string) string {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "sentinel", "ecs":
		return v
	}
	return "off"
}

// siemFlat is one row of a Log Analytics table: Azure Monitor takes no nested JSON, and
// the names are the names of the columns. The fields are always all there.
type siemFlat struct {
	TimeGenerated   string
	Severity        string
	EventAction     string
	Decoy           string
	Message         string
	SourceIp        string
	SourceCountry   string
	DestinationPort int
	Blocked         bool
	Sensor          string
	SensorVersion   string
}

// siemECS follows the Elastic Common Schema.
func siemECS(ev Event, node string) map[string]any {
	action := ev.Action
	if ev.Decoy != "" {
		action = ev.Decoy + "." + ev.Action
	}
	typ := "info"
	if ev.Action == "ban" {
		typ = "denied"
	}
	source := map[string]any{"ip": ev.IP}
	if ev.CC != "" && ev.CC != "??" {
		source["geo"] = map[string]any{"country_iso_code": ev.CC, "country_name": ev.Country}
	}
	out := map[string]any{
		"@timestamp": ev.T, "message": ev.Msg, "source": source,
		"event": map[string]any{"kind": "event", "category": []string{"intrusion_detection"}, "type": []string{typ},
			"action": action, "severity": siemSeverity(ev).ecs, "module": "atlas_ice", "dataset": "atlas_ice.events"},
		"observer":  map[string]any{"name": node, "product": "ATLAS//ICE", "type": "honeypot", "version": version},
		"atlas_ice": map[string]any{"decoy": ev.Decoy, "action": ev.Action, "blocked": ev.Action == "ban"},
	}
	if ev.Port > 0 {
		out["destination"] = map[string]any{"port": ev.Port}
	}
	return out
}

func siemRecord(ev Event, format, node string) any {
	if ev.Action == "" { // our own actions, and the log from before the separate fields
		if ev.Action = ev.Kind; ev.Stage == 3 && ev.Kind == "" {
			ev.Action = "ban"
		}
	}
	if format == "ecs" {
		return siemECS(ev, node)
	}
	country := ev.Country
	if ev.CC == "" || ev.CC == "??" {
		country = ""
	}
	return siemFlat{TimeGenerated: ev.T, Severity: siemSeverity(ev).name, EventAction: ev.Action, Decoy: ev.Decoy, Message: ev.Msg,
		SourceIp: ev.IP, SourceCountry: country, DestinationPort: ev.Port, Blocked: ev.Action == "ban", Sensor: node, SensorVersion: version}
}

// ---------- the files ----------

type siemOut struct {
	dir, format, node string
	mu                sync.Mutex
	f                 *os.File
	day               string
	failed            bool // already in the log
}

func newSiem(dir, format, node string) *siemOut {
	return &siemOut{dir: dir, format: siemFormat(format), node: node}
}

// add writes one event. What an attacker typed is only ever a JSON string: a line
// break in it is escaped, so it cannot add a line of its own.
func (s *siemOut) add(ev Event) {
	if s.format == "off" || ev.Kind == "report" || ev.Kind == "error" || len(ev.T) < 10 || !reHistDay.MatchString(ev.T[:10]) {
		return
	}
	j, err := json.Marshal(siemRecord(ev, s.format, s.node))
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(ev.T[:10], append(j, '\n')); err != nil && !s.failed {
		s.failed = true
		log.Printf("SIEM export: %v", err)
	} else if err == nil {
		s.failed = false
	}
}

func (s *siemOut) write(day string, line []byte) error {
	if s.f == nil || s.day != day {
		if s.f != nil {
			s.f.Close()
			s.f = nil
		}
		if err := os.MkdirAll(s.dir, 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(s.dir, "atlas-ice-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		s.f, s.day = f, day
	}
	_, err := s.f.Write(line)
	return err
}

// prune deletes the files older than siemDays, also after the export was turned off.
func (s *siemOut) prune(now time.Time) {
	limit := now.UTC().AddDate(0, 0, -siemDays).Format("2006-01-02")
	ents, _ := os.ReadDir(s.dir)
	for _, e := range ents {
		d, ok := strings.CutPrefix(e.Name(), "atlas-ice-")
		if d, ok2 := strings.CutSuffix(d, ".jsonl"); ok && ok2 && reHistDay.MatchString(d) && d < limit {
			os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}
