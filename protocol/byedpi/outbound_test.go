package byedpi

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
)

func buildTestClientHello(sni string) []byte {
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
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)
	pos := 9 + 2 + 32
	out[pos] = 0 // sess len
	pos++
	binary.BigEndian.PutUint16(out[pos:pos+2], 2)
	pos += 2 + 2
	out[pos] = 1
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(ext)))
	pos += 2
	copy(out[pos:], ext)
	return out
}

func TestParseStrategyAndSNIOffset(t *testing.T) {
	ch := buildTestClientHello("cdn.example.org")
	s, err := ParseStrategy(`--split 1+s --tlsrec 1+s --fake -1 --fake-sni test.example --ttl 4 --mod-http h,d --udp-fake 2`)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.SplitOffsets) != 1 || s.FakeTTL != 4 || s.FakeSNI != "test.example" || s.UDPFake != 2 {
		t.Fatalf("unexpected strategy: %+v", s)
	}
	pos, ok := resolveOffset(ch, s.SplitOffsets[0])
	if !ok {
		t.Fatal("expected SNI offset to resolve")
	}
	sniIdx := bytes.Index(ch, []byte("cdn.example.org"))
	if pos != sniIdx+1 {
		t.Fatalf("resolveOffset() = %d, want %d (sni+1)", pos, sniIdx+1)
	}
}

type chunkRecorderConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *chunkRecorderConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func TestDesyncConnSplitsPayloadAndTLSRecords(t *testing.T) {
	s, err := ParseStrategy(`--split 1+s --tlsrec 1+s`)
	if err != nil {
		t.Fatal(err)
	}
	rec := &chunkRecorderConn{}
	wrapped := wrapConn(rec, s)

	ch := buildTestClientHello("blocked.example.com")
	n, err := wrapped.Write(ch)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(ch) {
		t.Fatalf("Write returned %d, want %d", n, len(ch))
	}
	if len(rec.writes) != 2 {
		t.Fatalf("expected 2 TCP segments from split, got %d", len(rec.writes))
	}
	reassembled := append(append([]byte(nil), rec.writes[0]...), rec.writes[1]...)
	// Splitting one TLS record into two adds one 5-byte TLS record header.
	if len(reassembled) != len(ch)+5 {
		t.Fatalf("reassembled TLS records len = %d, want %d", len(reassembled), len(ch)+5)
	}
	if reassembled[0] != 0x16 {
		t.Fatalf("expected first record handshake 0x16, got 0x%02x", reassembled[0])
	}
	firstLen := int(binary.BigEndian.Uint16(reassembled[3:5]))
	secondStart := 5 + firstLen
	if reassembled[secondStart] != 0x16 {
		t.Fatalf("expected second TLS record header at %d, got 0x%02x", secondStart, reassembled[secondStart])
	}
}

func TestDesyncConnHTTPModsAndSubsequentWritesPassThrough(t *testing.T) {
	s, err := ParseStrategy(`--split 4 --mod-http h,u --round 1`)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	wrapped := wrapConn(client, s)
	done := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, server)
		done <- buf.Bytes()
	}()

	req := []byte("GET / HTTP/1.1\r\nHost: blocked.org\r\n\r\n")
	if _, err := wrapped.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped.Write([]byte("second-frame")); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	got := <-done
	if !bytes.Contains(got, []byte("hOsT: blocked.org")) {
		t.Fatalf("expected modified Host header in %q", got)
	}
	if !bytes.Contains(got, []byte("second-frame")) {
		t.Fatalf("expected second write passthrough in %q", got)
	}
}

type fakePacketConn struct {
	net.PacketConn
	mu    sync.Mutex
	count int
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	f.count++
	f.mu.Unlock()
	return len(p), nil
}

func TestDesyncPacketConnSendsUDPFakesOncePerDest(t *testing.T) {
	s, err := ParseStrategy(`--udp-fake 3`)
	if err != nil {
		t.Fatal(err)
	}
	pc := &fakePacketConn{}
	wrapped := wrapPacketConn(pc, s)
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	if _, err := wrapped.WriteTo([]byte("pkt1"), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped.WriteTo([]byte("pkt2"), dst); err != nil {
		t.Fatal(err)
	}
	// First WriteTo sends 3 fakes + 1 real = 4; second sends only 1 real = 5 total.
	if pc.count != 5 {
		t.Fatalf("packet count = %d, want 5", pc.count)
	}
}
