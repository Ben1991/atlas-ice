package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// redisFrom is one whole connection from ip: commands in, raw replies out.
func redisFrom(t *testing.T, ip string, cmds ...string) []string {
	t.Helper()
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() { redisConn(fromAddr{srv, ip}); close(done) }()
	defer func() { cli.Close(); <-done }()
	br := bufio.NewReader(cli)
	var out []string
	for _, c := range cmds {
		cli.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := cli.Write([]byte(c + "\r\n")); err != nil {
			t.Fatal(err)
		}
		out = append(out, readReply(t, br))
	}
	return out
}

type fromAddr struct {
	net.Conn
	ip string
}

func (c fromAddr) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 40000} }

func freshRedis(t *testing.T) {
	old := redisMem
	redisMem = newRedisState()
	t.Cleanup(func() { redisMem = old })
}

func wantReplies(t *testing.T, got []string, want ...string) {
	t.Helper()
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("reply %d: %q, want %q", i, got[i], want[i])
		}
	}
}

// Every redis-cli call is a connection of its own: what one sets, the next one finds.
func TestRedisRemembersKeysBetweenConnections(t *testing.T) {
	freshRedis(t)
	wantReplies(t, redisFrom(t, "198.51.100.7", "SET tmp:a one", "DBSIZE"), "+OK\r\n", ":4\r\n")
	r := redisFrom(t, "198.51.100.7", "GET tmp:a", "EXISTS tmp:a", "TYPE tmp:a", "DBSIZE", "DEL tmp:a")
	wantReplies(t, r[:4], "$3\r\none\r\n", ":1\r\n", "+string\r\n", ":4\r\n")
	if r[4] != ":1\r\n" {
		t.Errorf("DEL: %q", r[4])
	}
	wantReplies(t, redisFrom(t, "198.51.100.7", "GET tmp:a", "DBSIZE", "FLUSHALL"), "$-1\r\n", ":3\r\n", "+OK\r\n")
	wantReplies(t, redisFrom(t, "198.51.100.7", "DBSIZE", "KEYS *", "GET session:admin"), ":0\r\n", "*0\r\n", "$-1\r\n")
}

// One visitor must not read what another one left, nor find the data it deleted.
func TestRedisKeepsVisitorsApart(t *testing.T) {
	freshRedis(t)
	redisFrom(t, "198.51.100.7", "FLUSHALL", "SET tmp:a one", "CONFIG SET dir /var/spool/cron")
	wantReplies(t, redisFrom(t, "203.0.113.8", "GET tmp:a", "DBSIZE", "GET invoices:last", "CONFIG GET dir"),
		"$-1\r\n", ":3\r\n", "$7\r\n2024-Q2\r\n", "*2\r\n$3\r\ndir\r\n$14\r\n/var/lib/redis\r\n")
}

// INFO counts the keys there are, and like the real one has no db0 line when there are none.
func TestRedisInfoCountsTheKeys(t *testing.T) {
	freshRedis(t)
	info := func(before ...string) string {
		return redisInfoRaw(t, "198.51.100.7", before...)
	}
	if s := info(); !strings.Contains(s, "db0:keys=3,") {
		t.Errorf("%q", s)
	}
	if s := info("SET tmp:a one"); !strings.Contains(s, "db0:keys=4,") {
		t.Errorf("%q", s)
	}
	if s := info("FLUSHALL"); strings.Contains(s, "db0:") || !strings.Contains(s, "# Keyspace") {
		t.Errorf("%q", s)
	}
}

// redisInfoRaw reads the whole INFO reply, which has lines of its own.
func redisInfoRaw(t *testing.T, ip string, before ...string) string {
	t.Helper()
	srv, cli := net.Pipe()
	go redisConn(fromAddr{srv, ip})
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(cli)
	for _, c := range before {
		cli.Write([]byte(c + "\r\n"))
		readReply(t, br)
	}
	cli.Write([]byte("INFO\r\n"))
	head, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fmt.Sscanf(head, "$%d", &n)
	buf := make([]byte, n+2)
	for got := 0; got < len(buf); {
		k, err := br.Read(buf[got:])
		if err != nil {
			t.Fatal(err)
		}
		got += k
	}
	return string(buf)
}

// A setting stays too, except a password: nobody is asked for it afterwards.
func TestRedisRemembersSettings(t *testing.T) {
	freshRedis(t)
	redisFrom(t, "198.51.100.7", "CONFIG SET dir /var/spool/cron", "CONFIG SET requirepass hunter2")
	wantReplies(t, redisFrom(t, "198.51.100.7", "CONFIG GET dir", "CONFIG GET requirepass"),
		"*2\r\n$3\r\ndir\r\n$15\r\n/var/spool/cron\r\n", "*2\r\n$11\r\nrequirepass\r\n$0\r\n\r\n")
}

// What visitors leave is bounded: keys and bytes each, addresses and bytes in all, and time.
func TestRedisMemoryIsBounded(t *testing.T) {
	freshRedis(t)
	old := redisNow
	defer func() { redisNow = old }()
	at := time.Unix(1765891440, 0)
	redisNow = func() time.Time { return at }

	b := redisMem.open("198.51.100.7")
	for i := 0; i < 3*redisMaxKeys; i++ {
		redisMem.set(b, fmt.Sprint("k", i), "v")
	}
	if len(b.keys) != redisMaxKeys {
		t.Errorf("%d keys", len(b.keys))
	}
	if redisMem.set(b, "k0", "w"); b.keys["k0"] != "w" {
		t.Error("a full store still overwrites its own keys")
	}
	big := strings.Repeat("x", 60<<10)
	for i := 0; i < 20; i++ {
		redisMem.set(b, fmt.Sprint("k", i), big)
	}
	if n := b.size(); n > redisMaxBytes {
		t.Errorf("%d bytes for one address", n)
	}

	for i := 0; i < redisMaxIPs+50; i++ {
		at = at.Add(time.Second)
		b := redisMem.open(fmt.Sprintf("198.18.%d.%d", i/250, i%250))
		for k := 0; k < 4; k++ {
			redisMem.set(b, fmt.Sprint("k", k), big)
		}
	}
	total := 0
	for _, b := range redisMem.boxes {
		total += b.size()
	}
	if len(redisMem.boxes) > redisMaxIPs || total > redisMaxTotal {
		t.Errorf("%d addresses, %d bytes", len(redisMem.boxes), total)
	}
	last := fmt.Sprintf("198.18.%d.%d", (redisMaxIPs+49)/250, (redisMaxIPs+49)%250)
	if redisMem.open(last).keys["k1"] != big {
		t.Error("the newest visitor is the one to keep")
	}

	at = at.Add(redisLife + time.Second)
	if b := redisMem.open(last); len(b.keys) != 3 {
		t.Errorf("after a day the office data is back, got %d keys", len(b.keys))
	}
	if len(redisMem.boxes) != 1 {
		t.Errorf("%d addresses kept after their time", len(redisMem.boxes))
	}
}

// Two connections of one address at once (run with -race in CI or by hand).
func TestRedisSharedStateIsSafe(t *testing.T) {
	freshRedis(t)
	done := make(chan bool)
	for g := 0; g < 8; g++ {
		go func() {
			defer func() { done <- true }()
			srv, cli := net.Pipe()
			go redisConn(fromAddr{srv, "198.51.100.7"})
			defer cli.Close()
			br := bufio.NewReader(cli)
			cli.SetDeadline(time.Now().Add(5 * time.Second))
			for i := 0; i < 50; i++ {
				fmt.Fprintf(cli, "SET k%d v\r\n", i)
				br.ReadString('\n')
				fmt.Fprintf(cli, "DEL k%d\r\n", i)
				br.ReadString('\n')
			}
		}()
	}
	for g := 0; g < 8; g++ {
		<-done
	}
}
