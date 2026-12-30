package main

import (
	"errors"
	"net"
	"testing"
)

func TestLANAddr(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  config
		addr string
		lan  bool
	}{
		{"off", config{Listen: "127.0.0.1:8090", DashPass: "x"}, "127.0.0.1:8090", false},
		{"on", config{Listen: "127.0.0.1:8090", DashPass: "x", DashLAN: true}, "0.0.0.0:8090", true},
		{"on without a password", config{Listen: "127.0.0.1:8090", DashLAN: true}, "127.0.0.1:8090", false},
	} {
		if addr, lan := lanAddr(c.cfg); addr != c.addr || lan != c.lan {
			t.Errorf("%s: %s %v, want %s %v", c.name, addr, lan, c.addr, c.lan)
		}
	}
}

func TestFromLAN(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "192.168.1.20": true, "10.0.0.7": true, "172.16.4.2": true, "169.254.3.3": true,
		"198.51.100.4": false, "203.0.113.9": false, "172.32.0.1": false, "100.64.0.1": false, "2001:db8::1": false,
	} {
		if got := fromLAN(&net.TCPAddr{IP: net.ParseIP(ip)}); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}

type fakeConn struct {
	net.Conn
	ip     string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip)} }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

type fakeListener struct {
	net.Listener
	conns []*fakeConn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, errors.New("done")
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

func TestStrangersAreHungUpOn(t *testing.T) {
	stranger, phone := &fakeConn{ip: "198.51.100.4"}, &fakeConn{ip: "192.168.1.20"}
	got, err := lanListener{&fakeListener{conns: []*fakeConn{stranger, phone}}}.Accept()
	if err != nil || got != net.Conn(phone) || !stranger.closed || phone.closed {
		t.Fatalf("got %v %v, stranger closed %v, phone closed %v", got, err, stranger.closed, phone.closed)
	}
}
