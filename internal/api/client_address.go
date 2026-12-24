package api

import (
	"net"
	"net/http"
	"os"
	"strings"
)

// trustedProxies are the addresses of reverse proxies this service sits behind,
// from TRUSTED_PROXIES (comma-separated IPs or CIDRs), the same setting an
// Identity Agent reads. Empty by default: with no proxy in front, every
// forwarding header is written by the caller.
func trustedProxies() []*net.IPNet {
	var out []*net.IPNet
	for _, f := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			if strings.Contains(f, ":") {
				f += "/128"
			} else {
				f += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func isTrustedProxy(ip string, proxies []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range proxies {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// clientIP is the address of the connection, unless that connection is from a
// configured trusted proxy. Then, where CLIENT_ADDRESS_HEADER names a header,
// it is the one address that header holds, or the connection if it holds
// anything else. With no such header configured it is the nearest address in
// X-Forwarded-For that is not itself a trusted proxy. A forwarding header from
// anybody else is ignored: it is whatever the caller chose to write, and
// believing it lets a caller pick a fresh identity for every request, which
// defeats every rate limit and lets a sender be recorded as someone else.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	proxies := trustedProxies()
	if len(proxies) == 0 || !isTrustedProxy(host, proxies) {
		return host
	}
	// A proxy that states the caller in a header of its own, which it sets
	// itself on every request, is read from that header and from nothing
	// else. It is believed only on a connection from a trusted proxy, only
	// when it comes once, and only when it is an address. Otherwise the
	// connection is counted: a proxy that passed the caller's own copy along
	// beside its own, or left the header out, is not one whose word on the
	// caller can be taken, and counting the proxy shows in health at once.
	if name := clientAddressHeader(); name != "" {
		if stated := r.Header.Values(name); len(stated) == 1 {
			if ip := net.ParseIP(strings.TrimSpace(stated[0])); ip != nil {
				return ip.String()
			}
		}
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !isTrustedProxy(hop, proxies) {
			// One form for one address, so the same caller written two
			// ways is not counted as two.
			if ip := net.ParseIP(hop); ip != nil {
				return ip.String()
			}
			// Kept and answered as it stands only while it is as short as an
			// address.
			if len(hop) > maxAddressLength {
				return host
			}
			return hop
		}
	}
	return host
}

// maxAddressLength is the longest an IPv6 address is written, with room for a
// zone or a port.
const maxAddressLength = 64

// clientAddressHeader is the header CLIENT_ADDRESS_HEADER names, or none. The
// forwarding headers a proxy appends to are refused: their first line is the
// caller's own, so naming one here would believe whatever a caller wrote.
func clientAddressHeader() string {
	name := http.CanonicalHeaderKey(strings.TrimSpace(os.Getenv("CLIENT_ADDRESS_HEADER")))
	switch name {
	case "X-Forwarded-For", "Forwarded":
		return ""
	}
	return name
}
