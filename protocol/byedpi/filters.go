package byedpi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type filters struct {
	first, low, high int
	minor            *byte
	networks         []netip.Prefix
}

func interval(value string, limit int) (int, int, bool) {
	a, b, pair := strings.Cut(value, "-")
	if !pair {
		b = a
	}
	lo, e := strconv.Atoi(a)
	hi, f := strconv.Atoi(b)
	return lo, hi, e == nil && f == nil && lo > 0 && lo <= hi && hi <= limit
}

func (s *Strategy) check(name, value string) error {
	bad := func() error { return fmt.Errorf("invalid value for --%s", name) }
	switch name {
	case "round", "pf":
		lo, hi, ok := interval(value, 65535)
		if !ok {
			return bad()
		}
		if name == "round" {
			s.first = lo
			s.Rounds = hi
		} else {
			s.low = lo
			s.high = hi
		}
	case "tlsminor":
		n, err := strconv.ParseUint(value, 10, 8)
		if err != nil {
			return bad()
		}
		v := byte(n)
		s.minor = &v
	case "hosts", "ipset":
		// Imported profiles cannot request arbitrary reads from the app's filesystem.
		if !strings.HasPrefix(value, ":") || len(strings.Fields(value[1:])) == 0 {
			return fmt.Errorf("--%s requires an inline :list", name)
		}
		if name == "ipset" {
			for _, entry := range strings.Fields(value[1:]) {
				p, err := netip.ParsePrefix(entry)
				if err != nil {
					ip, e := netip.ParseAddr(entry)
					if e != nil {
						return bad()
					}
					p = netip.PrefixFrom(ip, ip.BitLen())
				}
				s.networks = append(s.networks, p)
			}
		}
	case "split", "tlsrec", "disorder", "oob", "disoob", "fake", "fake-offset":
		if _, ok := parseOffsetSpec(value); !ok {
			return bad()
		}
	case "ttl", "def-ttl", "udp-fake":
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 255 || (name == "udp-fake" && n > 32) {
			return bad()
		}
	}
	return nil
}

func (s *Strategy) allows(port uint16, remote net.Addr) bool {
	if s.low == 0 && len(s.networks) == 0 {
		return true
	}
	var addr netip.AddrPort
	if remote != nil {
		addr, _ = netip.ParseAddrPort(remote.String())
	}
	if port == 0 {
		port = addr.Port()
	}
	if s.low != 0 && (int(port) < s.low || int(port) > s.high) {
		return false
	}
	for _, p := range s.networks {
		if p.Contains(addr.Addr().Unmap()) {
			return true
		}
	}
	return len(s.networks) == 0
}

func (s *Strategy) matchesHost(data []byte) bool {
	if len(s.Hosts) == 0 {
		return true
	}
	var host string
	if i, ok := findTLSSNI(data); ok {
		n := int(binary.BigEndian.Uint16(data[i-2 : i]))
		if i+n > len(data) {
			return false
		}
		host = string(data[i : i+n])
	} else if i, ok := findHTTPHost(data); ok && isHTTPPayload(data) {
		v := data[i:]
		if end := bytes.IndexAny(v, "\r\n"); end >= 0 {
			v = v[:end]
		}
		host, _, _ = strings.Cut(strings.TrimSpace(string(v)), ":")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, list := range s.Hosts {
		for _, d := range strings.Fields(strings.TrimPrefix(list, ":")) {
			d = strings.ToLower(strings.Trim(d, "."))
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		}
	}
	return false
}
