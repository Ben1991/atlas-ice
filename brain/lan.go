package main

// DASH_LAN: the dashboard for the devices on the same local network. Off by default. It
// widens the listening address to the whole machine, so every connection is checked: only
// this machine and private addresses get an answer, the internet gets a closed door.

import (
	"log"
	"net"
)

// lanAddr is where to listen with DASH_LAN on. IPv4 only: at home an IPv6 address is
// usually a public one, and would not tell a neighbour from a stranger.
func lanAddr(cfg config) (string, bool) {
	if !cfg.DashLAN {
		return cfg.Listen, false
	}
	if cfg.DashPass == "" {
		log.Print("DASH_LAN is ignored: the dashboard has no password")
		return cfg.Listen, false
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return cfg.Listen, false
	}
	return net.JoinHostPort("0.0.0.0", port), true
}

func listenDash(cfg config) (net.Listener, error) {
	addr, lan := lanAddr(cfg)
	if !lan {
		return net.Listen("tcp", addr)
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	return lanListener{ln}, nil
}

type lanListener struct{ net.Listener }

func (l lanListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if fromLAN(c.RemoteAddr()) {
			return c, nil
		}
		c.Close()
	}
}

func fromLAN(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && (t.IP.IsLoopback() || t.IP.IsPrivate() || t.IP.IsLinkLocalUnicast())
}
