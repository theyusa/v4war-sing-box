//go:build with_lx_command

package trafficcontrol

import "time"

type connectionHistoryLx struct {
	limit    int
	age      time.Duration
	timer    *time.Timer
	deadline time.Time
	onClose  func(*TrackerMetadata)
}

// ConfigureHistoryLx applies to closed rows only. A nil callback leaves the
// accounting observer intact. The observer must not re-enter the manager.
func (m *Manager) ConfigureHistoryLx(limit int, age time.Duration, clear bool, onClose func(*TrackerMetadata)) {
	m.closedConnectionsAccess.Lock()
	defer m.closedConnectionsAccess.Unlock()
	h := &m.historyLx
	h.limit, h.age = limit, age
	if onClose != nil {
		h.onClose = onClose
	}
	m.pruneHistoryLx(time.Now(), clear)
}

func (m *Manager) pruneHistoryLx(now time.Time, clear bool) {
	h := &m.historyLx
	limit := h.limit
	if h.age <= 0 {
		limit = closedConnectionsLimit
	}
	for head := m.closedConnections.Front(); head != nil; head = m.closedConnections.Front() {
		if !clear && m.closedConnections.Len() <= limit && (h.age <= 0 || head.Value.ClosedAt.Add(h.age).After(now)) {
			break
		}
		m.evictHistoryLx()
	}
	var deadline time.Time
	if head := m.closedConnections.Front(); head != nil && h.age > 0 {
		deadline = head.Value.ClosedAt.Add(h.age)
	}
	if deadline.Equal(h.deadline) {
		return
	}
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	h.deadline = deadline
	if !deadline.IsZero() {
		h.timer = time.AfterFunc(time.Until(deadline), func() {
			m.closedConnectionsAccess.Lock()
			defer m.closedConnectionsAccess.Unlock()
			m.pruneHistoryLx(time.Now(), false)
		})
	}
}

func (h *connectionHistoryLx) account(row *TrackerMetadata) {
	if h.onClose != nil {
		h.onClose(row)
	}
}

func (h *connectionHistoryLx) close() {
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	h.deadline = time.Time{}
	h.onClose = nil
}
