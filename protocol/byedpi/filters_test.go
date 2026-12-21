package byedpi

import (
	"net"
	"testing"
)

func TestFilterLimits(t *testing.T) {
	s, e := ParseStrategy("--hosts ':example.org example.net' --pf 443-444 --ipset :192.0.2.0/24 --round 2-3 --tlsminor 2")
	if e != nil {
		t.Fatal(e)
	}
	a := &net.TCPAddr{IP: net.ParseIP("192.0.2.8"), Port: 443}
	if !s.allows(443, a) || s.allows(80, a) || s.allows(443, nil) || s.matchesHost(buildTestClientHello("badexample.org")) {
		t.Fatal("filter mismatch")
	}
	c := &chunkRecorderConn{}
	w := wrapConn(c, s)
	for i, v := range []byte{1, 2, 2, 1} {
		p := buildTestClientHello("cdn.example.org")
		if _, e = w.Write(p); e != nil || c.writes[i][2] != v || p[2] != 1 {
			t.Fatal(i, e)
		}
	}
	for _, bad := range []string{"--pf 0", "--round 4-1", "--ipset :bad", "--tlsminor 256", "--hosts /tmp/example", "--split nonsense"} {
		if _, e := ParseStrategy(bad); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestRecordBodyPosition(t *testing.T) {
	p := buildTestClientHello("example.org")
	s, err := ParseStrategy("--tlsrec 2")
	if err != nil {
		t.Fatal(err)
	}
	out := splitTLSRecords(p, s.TLSRecOffsets)
	if len(out) != len(p)+5 || out[3] != 0 || out[4] != 2 {
		t.Fatal("wrong first record size")
	}
}
