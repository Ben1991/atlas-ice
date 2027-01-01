package main

// What a visitor leaves on the fake Redis, so that its next connection finds it
// again: every redis-cli call is a connection of its own. Each address has its
// own copy of the office data and sees nothing of the others'.

import (
	"maps"
	"sync"
	"time"
)

const (
	redisMaxKeys  = 100
	redisMaxBytes = 256 << 10 // one address
	redisMaxIPs   = 1000
	redisMaxTotal = 16 << 20 // all of them
	redisLife     = 24 * time.Hour
)

var redisNow = time.Now // tests set it

type redisBox struct {
	keys, conf map[string]string
	at         time.Time
}

// redisState is locked by who uses a box, for as long as it does.
type redisState struct {
	sync.Mutex
	boxes map[string]*redisBox
}

func newRedisState() *redisState { return &redisState{boxes: map[string]*redisBox{}} }

var redisMem = newRedisState()

var (
	redisOffice = map[string]string{"backup:billing": "1", "session:admin": "a8f3c1", "invoices:last": "2024-Q2"}
	redisConf   = map[string]string{"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "requirepass": "", "protected-mode": "no",
		"bind": "", "port": "6379", "save": "3600 1 300 100 60 10000", "appendonly": "no", "maxmemory": "0", "daemonize": "no"}
)

func (b *redisBox) size() int {
	n := 0
	for _, m := range []map[string]string{b.keys, b.conf} {
		for k, v := range m {
			n += len(k) + len(v)
		}
	}
	return n
}

// open returns the data of ip, new if it never came or came long ago. An
// unknown address has nothing to be found by: it gets a copy nobody keeps.
func (s *redisState) open(ip string) *redisBox {
	s.Lock()
	defer s.Unlock()
	now := redisNow()
	for k, b := range s.boxes {
		if now.Sub(b.at) > redisLife {
			delete(s.boxes, k)
		}
	}
	b := s.boxes[ip]
	if b == nil {
		b = &redisBox{keys: maps.Clone(redisOffice), conf: maps.Clone(redisConf)}
		if ip != "" {
			s.boxes[ip] = b
		}
	}
	b.at = now
	s.trim(b)
	return b
}

// set stores one key if there is room for it. The caller holds the lock, or is a test.
func (s *redisState) set(b *redisBox, k, v string) {
	old, had := b.keys[k]
	if !had && len(b.keys) >= redisMaxKeys || b.size()+len(k)+len(v)-len(old) > redisMaxBytes {
		return
	}
	b.keys[k] = v
	s.trim(b)
}

// trim drops the addresses not seen for longest until the rest fits; never keep.
func (s *redisState) trim(keep *redisBox) {
	total := 0
	for _, b := range s.boxes {
		total += b.size()
	}
	for len(s.boxes) > redisMaxIPs || total > redisMaxTotal {
		oldest := ""
		for ip, b := range s.boxes {
			if b != keep && (oldest == "" || b.at.Before(s.boxes[oldest].at)) {
				oldest = ip
			}
		}
		if oldest == "" {
			return
		}
		total -= s.boxes[oldest].size()
		delete(s.boxes, oldest)
	}
}
