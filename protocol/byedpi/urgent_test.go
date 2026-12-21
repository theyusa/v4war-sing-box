package byedpi

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Model route.trackedConn, which exposes its upstream but hides syscall.Conn.
type trackedTestConn struct{ net.Conn }

func (c trackedTestConn) Upstream() any           { return c.Conn }
func (c trackedTestConn) WriterReplaceable() bool { return true }

func TestOOBPresetStream(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testOOBStream(t, false) })
	t.Run("tracked", func(t *testing.T) { testOOBStream(t, true) })
}

func testOOBStream(t *testing.T, tracked bool) {
	s, err := ParseStrategy("-o1 -s4 -s6 -a1")
	if err != nil || len(s.OOBOffsets) != 1 || len(s.SplitOffsets) != 2 || s.UDPFake != 1 {
		t.Fatal(s, err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	var written int64
	if tracked {
		client = bufio.NewCounterConn(trackedTestConn{client}, nil, []N.CountFunc{func(n int64) { written += n }})
	}
	const msg = "abcdefghij"
	n, err := wrapConn(client, s).Write([]byte(msg))
	if err != nil || n != len(msg) {
		t.Fatal(n, err)
	}
	if tracked && written != int64(len(msg)) {
		t.Fatal("wrong byte count", written)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != msg {
		t.Fatal(string(buf), err)
	}
}
