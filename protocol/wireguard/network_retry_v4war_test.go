package wireguard

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Failed return must remain pending and must not mask a later interface event.
func TestFailedNetworkReturnRemainsPendingV4War(t *testing.T) {
	w := newBareTestEndpoint("wg-retry")
	w.active = true
	w.networkLosses.Store(1)
	w.openedAt = time.Now()
	// A bare endpoint has no tunnel, so Start returns errTornDownLx.
	require.Error(t, w.openLinkLx())
	require.Equal(t, uint64(0), w.lossesSeen.Load())
	require.True(t, w.linkOverdueLx())
	require.True(t, w.openedAt.IsZero())
	retryAfter := w.bindRetryAfter
	for range 10 {
		w.awaitLinkLx()
	}
	require.Equal(t, retryAfter, w.bindRetryAfter, "burst of dials must not repeatedly attempt a failed bind")
}
