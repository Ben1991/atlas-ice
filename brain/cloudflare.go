package main

import (
	"net/http"
	"net/netip"
	"strings"
)

// cloudflareNets are the addresses Cloudflare connects from, as published on
// https://www.cloudflare.com/ips/ (read on 2026-12-28). brain and lures carry the same
// list; scripts/test_cloudflare.py checks that.
var cloudflareNets = func() (out []netip.Prefix) {
	for _, s := range strings.Fields(`
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// isCloudflare says ip belongs to Cloudflare: behind it are many visitors, not one.
func isCloudflare(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range cloudflareNets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// behindCloudflare returns the visitor's address when ip, the one that connected, is
// Cloudflare's and names the visitor. From anyone else the header proves nothing.
func behindCloudflare(ip string, h http.Header) string {
	if isCloudflare(ip) {
		if a, err := netip.ParseAddr(strings.TrimSpace(h.Get("CF-Connecting-IP"))); err == nil && a.Zone() == "" {
			return a.Unmap().String()
		}
	}
	return ip
}
