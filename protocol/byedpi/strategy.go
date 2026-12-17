package byedpi

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

type offsetAnchor int

const (
	anchorStart offsetAnchor = iota
	anchorEnd
	anchorTLSSNI
	anchorHTTPHost
)

type offsetSpec struct {
	anchor offsetAnchor
	offset int
}

// Strategy holds the parsed CIADPI-compatible desynchronization options for an outbound.
type Strategy struct {
	SplitOffsets    []offsetSpec
	DisorderOffsets []offsetSpec
	OOBOffsets      []offsetSpec
	DisOOBOffsets   []offsetSpec
	FakeOffsets     []offsetSpec
	TLSRecOffsets   []offsetSpec

	FakeSNI    string
	FakeData   []byte
	FakeTTL    int
	DefaultTTL int
	OOBData    byte
	UDPFake    int
	Rounds     int
	ModHTTP    []string
	Proto      string
	Hosts      []string
	AutoModes  []string
	WaitSend   bool
	DropSACK   bool
	TFO        bool
}

// ParseStrategy validates and converts CLI-style ByeDPI arguments into a Strategy.
func ParseStrategy(rawArgs string) (*Strategy, error) {
	tokens, err := ParseArgs(rawArgs)
	if err != nil {
		return nil, err
	}
	s := &Strategy{
		FakeSNI: "www.google.com",
		OOBData: 'a',
		Rounds:  1,
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if strings.HasPrefix(tok, "--") {
			name, val, hasVal := strings.Cut(strings.TrimPrefix(tok, "--"), "=")
			if !hasVal && longTakesValue(name) && i+1 < len(tokens) {
				i++
				val = tokens[i]
			}
			s.applyOption(name, val)
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			for j := 1; j < len(tok); j++ {
				short := tok[j]
				if longName := shortToLongName(short); longName != "" {
					var val string
					if longTakesValue(longName) {
						if j+1 < len(tok) {
							val = tok[j+1:]
						} else if i+1 < len(tokens) {
							i++
							val = tokens[i]
						}
						s.applyOption(longName, val)
						break
					}
					s.applyOption(longName, "")
				}
			}
		}
	}
	if len(s.FakeOffsets) > 0 && s.FakeTTL <= 0 {
		s.FakeTTL = 3
	}
	return s, nil
}

func longTakesValue(name string) bool {
	spec, ok := strategyFlags[name]
	return ok && spec.value
}

func shortToLongName(short byte) string {
	for name, spec := range strategyFlags {
		if len(spec.short) > 0 && spec.short[0] == short {
			return name
		}
	}
	return ""
}

func (s *Strategy) applyOption(name, val string) {
	switch name {
	case "split":
		if off, ok := parseOffsetSpec(val); ok {
			s.SplitOffsets = append(s.SplitOffsets, off)
		}
	case "disorder":
		if off, ok := parseOffsetSpec(val); ok {
			s.DisorderOffsets = append(s.DisorderOffsets, off)
		}
	case "oob":
		if off, ok := parseOffsetSpec(val); ok {
			s.OOBOffsets = append(s.OOBOffsets, off)
		}
	case "disoob":
		if off, ok := parseOffsetSpec(val); ok {
			s.DisOOBOffsets = append(s.DisOOBOffsets, off)
		}
	case "fake", "fake-offset":
		if off, ok := parseOffsetSpec(val); ok {
			s.FakeOffsets = append(s.FakeOffsets, off)
		}
	case "tlsrec":
		if off, ok := parseOffsetSpec(val); ok {
			s.TLSRecOffsets = append(s.TLSRecOffsets, off)
		}
	case "fake-sni":
		if strings.TrimSpace(val) != "" {
			s.FakeSNI = strings.TrimSpace(val)
		}
	case "fake-data":
		s.FakeData = decodeFakeData(val)
	case "ttl":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 && n <= 255 {
			s.FakeTTL = n
		}
	case "def-ttl":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 && n <= 255 {
			s.DefaultTTL = n
		}
	case "oob-data":
		if b := decodeFakeData(val); len(b) > 0 {
			s.OOBData = b[0]
		}
	case "udp-fake":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 && n <= 32 {
			s.UDPFake = n
		}
	case "round":
		if end := strings.TrimSpace(val); end != "" {
			first := strings.SplitN(end, "-", 2)[0]
			if n, err := strconv.Atoi(first); err == nil && n > 0 {
				s.Rounds = n
			}
		}
	case "mod-http":
		for _, part := range strings.Split(val, ",") {
			if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
				s.ModHTTP = append(s.ModHTTP, p)
			}
		}
	case "proto":
		s.Proto = strings.ToLower(strings.TrimSpace(val))
	case "hosts":
		if strings.TrimSpace(val) != "" {
			s.Hosts = append(s.Hosts, strings.TrimSpace(val))
		}
	case "auto":
		if strings.TrimSpace(val) != "" {
			s.AutoModes = append(s.AutoModes, strings.TrimSpace(val))
		}
	case "wait-send":
		s.WaitSend = true
	case "drop-sack":
		s.DropSACK = true
	case "tfo":
		s.TFO = true
	}
}

func decodeFakeData(raw string) []byte {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if b, err := hex.DecodeString(s[2:]); err == nil && len(b) > 0 {
			return b
		}
	}
	return []byte(s)
}

func parseOffsetSpec(raw string) (offsetSpec, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return offsetSpec{}, false
	}
	anchor := anchorStart
	numPart := s
	switch {
	case strings.Contains(s, "+s"):
		anchor = anchorTLSSNI
		numPart = strings.ReplaceAll(s, "+s", "")
	case strings.Contains(s, "+h"):
		anchor = anchorHTTPHost
		numPart = strings.ReplaceAll(s, "+h", "")
	case strings.Contains(s, "+e"):
		anchor = anchorEnd
		numPart = strings.ReplaceAll(s, "+e", "")
	case strings.Contains(s, "+n"):
		anchor = anchorTLSSNI
		numPart = strings.ReplaceAll(s, "+n", "")
	}
	numPart = strings.TrimSuffix(numPart, "+")
	if numPart == "" || numPart == "s" || numPart == "h" || numPart == "n" {
		if s == "s" {
			return offsetSpec{anchor: anchorTLSSNI, offset: 0}, true
		}
		if s == "h" {
			return offsetSpec{anchor: anchorHTTPHost, offset: 0}, true
		}
		return offsetSpec{anchor: anchor, offset: 0}, true
	}
	n, err := strconv.Atoi(numPart)
	if err != nil {
		return offsetSpec{}, false
	}
	return offsetSpec{anchor: anchor, offset: n}, true
}

func resolveOffset(payload []byte, spec offsetSpec) (int, bool) {
	var base int
	switch spec.anchor {
	case anchorStart:
		base = 0
	case anchorEnd:
		base = len(payload)
	case anchorTLSSNI:
		idx, ok := findTLSSNI(payload)
		if !ok {
			return 0, false
		}
		base = idx
	case anchorHTTPHost:
		idx, ok := findHTTPHost(payload)
		if !ok {
			return 0, false
		}
		base = idx
	}
	pos := base + spec.offset
	if spec.anchor == anchorStart && spec.offset < 0 {
		pos = len(payload) + spec.offset
	}
	if pos <= 0 || pos >= len(payload) {
		return 0, false
	}
	return pos, true
}

// findTLSSNI returns the byte index where the SNI hostname begins inside a TLS ClientHello packet.
func findTLSSNI(p []byte) (int, bool) {
	if len(p) < 43 || p[0] != 0x16 || p[5] != 0x01 {
		return 0, false
	}
	recordLen := int(binary.BigEndian.Uint16(p[3:5]))
	end := 5 + recordLen
	if end > len(p) {
		end = len(p)
	}
	// TLS Handshake header: type(1) + len(3) + version(2) + random(32) = 38 bytes after record header (index 5)
	pos := 5 + 4 + 2 + 32
	if pos >= end {
		return 0, false
	}
	sessLen := int(p[pos])
	pos += 1 + sessLen
	if pos+2 > end {
		return 0, false
	}
	csLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return 0, false
	}
	compLen := int(p[pos])
	pos += 1 + compLen
	if pos+2 > end {
		return 0, false
	}
	extTotalLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(p[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(p[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return 0, false
		}
		if extType == 0x0000 && extLen >= 5 {
			// ServerNameList len(2) + NameType(1) + HostName len(2) + HostName
			listPos := pos + 2
			if listPos+3 <= pos+extLen && p[listPos] == 0x00 {
				return listPos + 3, true
			}
		}
		pos += extLen
	}
	return 0, false
}

// findHTTPHost returns the byte index of the hostname value on the Host header line.
func findHTTPHost(p []byte) (int, bool) {
	lower := bytes.ToLower(p)
	for _, needle := range [][]byte{[]byte("\r\nhost:"), []byte("\nhost:")} {
		if idx := bytes.Index(lower, needle); idx >= 0 {
			valIdx := idx + len(needle)
			for valIdx < len(p) && (p[valIdx] == ' ' || p[valIdx] == '\t') {
				valIdx++
			}
			if valIdx < len(p) {
				return valIdx, true
			}
		}
	}
	return 0, false
}

func isHTTPPayload(p []byte) bool {
	for _, prefix := range [][]byte{
		[]byte("GET "), []byte("POST "), []byte("HEAD "),
		[]byte("PUT "), []byte("DELETE "), []byte("OPTIONS "),
		[]byte("PATCH "), []byte("CONNECT "),
	} {
		if bytes.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}
