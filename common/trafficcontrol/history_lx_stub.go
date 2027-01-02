//go:build !with_lx_command

package trafficcontrol

import "time"

type connectionHistoryLx struct{}

func (m *Manager) pruneHistoryLx(_ time.Time, clear bool) {
	for m.closedConnections.Len() > closedConnectionsLimit || (clear && m.closedConnections.Len() > 0) {
		m.evictHistoryLx()
	}
}

func (h *connectionHistoryLx) account(row *TrackerMetadata) {}

func (h *connectionHistoryLx) close() {}
