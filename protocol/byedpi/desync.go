package byedpi

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sort"
	"sync"
	"syscall"

	N "github.com/sagernet/sing/common/network"
)

// Follow only transparent writers (e.g. route.trackedConn), never a tunnel or TLS layer.
type socketWriter interface {
	io.Writer
	syscall.Conn
}

type desyncConn struct {
	net.Conn
	strategy    *Strategy
	mu          sync.Mutex
	roundCount  int
	ttlInit     bool
	hostAllowed bool
}

func wrapConn(conn net.Conn, strategy *Strategy) net.Conn {
	if strategy == nil {
		return conn
	}
	return &desyncConn{
		Conn:     conn,
		strategy: strategy,
	}
}

func (c *desyncConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	round := c.roundCount
	if round == 0 {
		c.hostAllowed = c.strategy.matchesHost(p)
	}
	allowed := c.hostAllowed
	if round < c.strategy.Rounds {
		c.roundCount++
	}
	ttlInit := c.ttlInit
	if !ttlInit {
		c.ttlInit = true
	}
	c.mu.Unlock()

	if !allowed {
		return c.Conn.Write(p)
	}
	if !ttlInit {
		if tcpConn, ok := c.Conn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(true)
		}
		if c.strategy.DefaultTTL > 0 {
			_, _ = setConnTTL(c.Conn, c.strategy.DefaultTTL)
		}
	}

	if round+1 < c.strategy.first || round >= c.strategy.Rounds || !matchesProto(c.strategy.Proto, p) {
		return c.Conn.Write(p)
	}

	payload := append([]byte(nil), p...)
	if v := c.strategy.minor; v != nil && len(payload) >= 5 && payload[0] == 22 && payload[1] == 3 {
		payload[2] = *v
	}
	payload = applyHTTPMods(payload, c.strategy.ModHTTP)
	if len(c.strategy.TLSRecOffsets) > 0 {
		payload = splitTLSRecords(payload, c.strategy.TLSRecOffsets)
	}

	cuts := collectCutPoints(payload, c.strategy)
	if len(c.strategy.FakeOffsets) > 0 {
		c.trySendFakeDecoy(payload)
	}

	if len(cuts) == 0 {
		n, err := writeAll(c.Conn, payload)
		if err != nil {
			if n > len(p) {
				n = len(p)
			}
			return n, err
		}
		return len(p), nil
	}

	start := 0
	for _, cut := range cuts {
		if cut <= start || cut >= len(payload) {
			continue
		}
		var err error
		urgent := false
		for _, spec := range c.strategy.OOBOffsets {
			if pos, ok := resolveOffset(payload, spec); ok && pos == cut {
				urgent = true
				break
			}
		}
		if urgent {
			err = writeUrgent(c.Conn, payload[start:cut], c.strategy.OOBData)
		} else {
			_, err = writeAll(c.Conn, payload[start:cut])
		}
		if err != nil {
			return 0, err
		}
		start = cut
	}
	if start < len(payload) {
		if _, err := writeAll(c.Conn, payload[start:]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *desyncConn) trySendFakeDecoy(payload []byte) {
	ttl := c.strategy.FakeTTL
	if ttl <= 0 {
		ttl = 3
	}
	prevTTL, ok := setConnTTL(c.Conn, ttl)
	if !ok {
		return
	}
	defer func() {
		if prevTTL > 0 {
			_, _ = setConnTTL(c.Conn, prevTTL)
		} else {
			_, _ = setConnTTL(c.Conn, 64)
		}
	}()

	decoy := buildFakeDecoy(payload, c.strategy)
	if len(decoy) > 0 {
		_, _ = c.Conn.Write(decoy)
	}
}

func buildFakeDecoy(realPayload []byte, s *Strategy) []byte {
	if len(s.FakeData) > 0 {
		return s.FakeData
	}
	if len(realPayload) > 5 && realPayload[0] == 0x16 {
		return buildMinimalFakeClientHello(s.FakeSNI)
	}
	if isHTTPPayload(realPayload) {
		host := s.FakeSNI
		if host == "" {
			host = "www.google.com"
		}
		return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	}
	return nil
}

func buildMinimalFakeClientHello(sni string) []byte {
	if sni == "" {
		sni = "www.google.com"
	}
	host := []byte(sni)
	extLen := 2 + 1 + 2 + len(host)
	ext := make([]byte, 4+extLen)
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(extLen))
	binary.BigEndian.PutUint16(ext[4:6], uint16(1+2+len(host)))
	ext[6] = 0x00
	binary.BigEndian.PutUint16(ext[7:9], uint16(len(host)))
	copy(ext[9:], host)

	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + len(ext)
	hsLen := 4 + bodyLen
	out := make([]byte, 5+hsLen)
	out[0] = 0x16
	out[1], out[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(hsLen))
	out[5] = 0x01
	out[6] = byte(bodyLen >> 16)
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)
	pos := 9
	out[pos], out[pos+1] = 0x03, 0x03 // TLS 1.2 legacy
	pos += 2 + 32                     // zero random
	out[pos] = 0                      // session id len
	pos++
	binary.BigEndian.PutUint16(out[pos:pos+2], 2) // 1 cipher suite
	pos += 2
	out[pos], out[pos+1] = 0x13, 0x01 // TLS_AES_128_GCM_SHA256
	pos += 2
	out[pos] = 1 // compression len
	pos++
	out[pos] = 0 // null compression
	pos++
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(ext)))
	pos += 2
	copy(out[pos:], ext)
	return out
}

func splitTLSRecords(payload []byte, specs []offsetSpec) []byte {
	if len(payload) < 7 || payload[0] != 0x16 {
		return payload
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen <= 1 || 5+recLen > len(payload) {
		return payload
	}
	cut := 0
	for _, spec := range specs {
		// Absolute record offsets are relative to the TLS body, not its header.
		if spec.anchor == anchorStart && spec.offset > 0 {
			spec.offset += 5
		}
		if pos, ok := resolveOffset(payload[:5+recLen], spec); ok && pos > 5 && pos < 5+recLen {
			cut = pos
			break
		}
	}
	if cut == 0 {
		// Default midpoint if offset didn't match inner SNI (e.g. generic TLS record split)
		cut = 5 + recLen/2
	}
	bodyCut := cut - 5
	if bodyCut <= 0 || bodyCut >= recLen {
		return payload
	}
	firstBody := payload[5 : 5+bodyCut]
	secondBody := payload[5+bodyCut : 5+recLen]
	tail := payload[5+recLen:]

	out := make([]byte, 0, len(payload)+5)
	out = append(out, payload[0], payload[1], payload[2], byte(len(firstBody)>>8), byte(len(firstBody)))
	out = append(out, firstBody...)
	out = append(out, payload[0], payload[1], payload[2], byte(len(secondBody)>>8), byte(len(secondBody)))
	out = append(out, secondBody...)
	out = append(out, tail...)
	return out
}

func applyHTTPMods(payload []byte, mods []string) []byte {
	if len(mods) == 0 || !isHTTPPayload(payload) {
		return payload
	}
	out := payload
	for _, mod := range mods {
		switch mod {
		case "h", "host":
			if idx := bytes.Index(bytes.ToLower(out), []byte("\nhost:")); idx >= 0 && idx+5 <= len(out) {
				copy(out[idx+1:idx+5], []byte("hOsT"))
			}
		case "d", "domain":
			if hostVal, ok := findHTTPHost(out); ok {
				for i := hostVal; i < len(out) && out[i] != '\r' && out[i] != '\n'; i += 2 {
					if out[i] >= 'a' && out[i] <= 'z' {
						out[i] -= 32
					}
				}
			}
		case "u", "unixeol":
			if headerEnd := bytes.Index(out, []byte("\r\n\r\n")); headerEnd >= 0 {
				hdr := bytes.ReplaceAll(out[:headerEnd+4], []byte("\r\n"), []byte("\n"))
				rest := out[headerEnd+4:]
				combined := make([]byte, 0, len(hdr)+len(rest))
				combined = append(combined, hdr...)
				combined = append(combined, rest...)
				out = combined
			}
		}
	}
	return out
}

func collectCutPoints(payload []byte, s *Strategy) []int {
	var all []offsetSpec
	all = append(all, s.SplitOffsets...)
	all = append(all, s.DisorderOffsets...)
	all = append(all, s.OOBOffsets...)
	all = append(all, s.DisOOBOffsets...)
	if len(all) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(all))
	cuts := make([]int, 0, len(all))
	for _, spec := range all {
		pos, ok := resolveOffset(payload, spec)
		if !ok {
			if spec.anchor == anchorTLSSNI && len(payload) > 10 && payload[0] == 0x16 {
				pos = len(payload) / 2
				ok = pos > 0 && pos < len(payload)
			}
		}
		if ok {
			if _, exists := seen[pos]; !exists {
				seen[pos] = struct{}{}
				cuts = append(cuts, pos)
			}
		}
	}
	sort.Ints(cuts)
	return cuts
}

func matchesProto(proto string, p []byte) bool {
	switch proto {
	case "", "any", "t,h", "h,t":
		return true
	case "t", "tls":
		return len(p) > 0 && p[0] == 0x16
	case "h", "http":
		return isHTTPPayload(p)
	default:
		return true
	}
}

func writeAll(conn net.Conn, data []byte) (int, error) {
	written := 0
	for written < len(data) {
		n, err := conn.Write(data[written:])
		if n == 0 && err == nil {
			return written, io.ErrNoProgress
		}
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func setConnTTL(conn net.Conn, ttl int) (int, bool) {
	writer, _ := N.UnwrapCountWriter(conn, nil)
	scConn, ok := writer.(socketWriter)
	if !ok {
		return 0, false
	}
	raw, err := scConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	isV6 := false
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr.IP != nil && addr.IP.To4() == nil {
		isV6 = true
	}
	prev := 0
	applied := false
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			if v, err := getsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS); err == nil {
				prev = v
			}
			if setsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl) == nil {
				applied = true
			}
		} else {
			if v, err := getsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL); err == nil {
				prev = v
			}
			if setsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl) == nil {
				applied = true
			}
		}
	})
	return prev, applied
}

const maxSeenUDPPeers = 1024

type desyncPacketConn struct {
	net.PacketConn
	strategy *Strategy
	mu       sync.Mutex
	seen     map[string]struct{}
	order    []string
}

func wrapPacketConn(pc net.PacketConn, strategy *Strategy) net.PacketConn {
	if strategy == nil || strategy.UDPFake <= 0 {
		return pc
	}
	return &desyncPacketConn{
		PacketConn: pc,
		strategy:   strategy,
		seen:       make(map[string]struct{}),
	}
}

func (c *desyncPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.strategy.allows(0, addr) || len(c.strategy.Hosts) > 0 {
		return c.PacketConn.WriteTo(p, addr)
	}
	key := ""
	if addr != nil {
		key = addr.String()
	}
	c.mu.Lock()
	_, already := c.seen[key]
	if !already {
		if len(c.seen) >= maxSeenUDPPeers {
			evict := c.order[0]
			c.order[0] = ""
			c.order = c.order[1:]
			delete(c.seen, evict)
		}
		c.seen[key] = struct{}{}
		c.order = append(c.order, key)
	}
	c.mu.Unlock()

	if !already {
		decoy := c.strategy.FakeData
		if len(decoy) == 0 {
			decoy = make([]byte, 64)
			decoy[0] = 0xc0
		}
		for i := 0; i < c.strategy.UDPFake; i++ {
			_, _ = c.PacketConn.WriteTo(decoy, addr)
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

// MSG_OOB marks only the final byte as urgent. Keep the caller's buffer intact.
func writeUrgent(conn net.Conn, data []byte, marker byte) error {
	writer, counters := N.UnwrapCountWriter(conn, nil)
	sock, ok := writer.(socketWriter)
	if !ok {
		return syscall.EOPNOTSUPP
	}
	raw, err := sock.SyscallConn()
	if err != nil {
		return err
	}
	buf := make([]byte, len(data)+1)
	copy(buf, data)
	buf[len(data)] = marker
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		n, e := sendUrgent(fd, buf)
		if e == syscall.EAGAIN || e == syscall.EINTR {
			return false
		}
		sendErr = e
		if e == nil && n != len(buf) {
			sendErr = io.ErrShortWrite
		}
		return true
	})
	if err != nil {
		return err
	}
	if sendErr == nil {
		for _, count := range counters {
			count(int64(len(data)))
		}
	}
	return sendErr
}
