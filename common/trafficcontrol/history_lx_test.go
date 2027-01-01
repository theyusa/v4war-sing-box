//go:build with_lx_command

package trafficcontrol

import (
	"testing"
	"time"
)

func TestHistoryLx(t *testing.T) {
	m := NewManager()
	defer m.Clear()
	node := &actualNode{tag: "tag"}
	var accounted int64
	m.ConfigureHistoryLx(2, time.Minute, false, func(row *TrackerMetadata) { accounted += row.Upload.Load() })
	_, active := routedActual(t, m, node)
	defer active.Close()
	closeOne := func(n int64) {
		_, c := routedActual(t, m, node)
		c.Metadata().Upload.Store(n)
		c.Close()
	}
	closeOne(1)
	closeOne(2)
	closeOne(3)
	if rows := m.ClosedConnections(); len(rows) != 2 || rows[0].Upload.Load() != 2 {
		t.Fatal("limit")
	}
	m.ConfigureHistoryLx(2, time.Minute, true, nil)
	if len(m.ClosedConnections()) != 0 || m.ConnectionsLen() != 1 {
		t.Fatal("clear")
	}
	m.ConfigureHistoryLx(0, time.Minute, false, nil)
	closeOne(4)
	if len(m.ClosedConnections()) != 0 {
		t.Fatal("disabled")
	}
	m.ConfigureHistoryLx(2, 10*time.Millisecond, false, nil)
	closeOne(5)
	deadline := time.Now().Add(time.Second)
	for {
		m.closedConnectionsAccess.Lock()
		count := m.closedConnections.Len()
		m.closedConnectionsAccess.Unlock()
		if count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle expiry")
		}
		time.Sleep(time.Millisecond)
	}
	if up, _ := m.Total(); up != 15 || accounted != 15 {
		t.Fatalf("bytes %d, accounted %d", up, accounted)
	}
}
