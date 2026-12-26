package cachefile

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

func TestClearDNSCacheAcrossFlushAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	c := startTestCacheFile(t, path, nil)
	address := netip.MustParseAddr("198.18.1.7")
	require.NoError(t, c.FakeIPStore(address, "fake.example"))
	expires := time.Now().Add(time.Hour)
	require.NoError(t, c.SaveDNSCache("direct", "old.example.", 1, []byte{1}, expires))
	c.SaveDNSCacheAsync("remote", "pending.example.", 28, []byte{2}, expires, logger.NOP())
	_, _, found := c.LoadDNSCache("remote", "pending.example.", 28)
	require.True(t, found)
	require.NoError(t, c.ClearDNSCache())
	require.NoError(t, c.SaveDNSCache("direct", "new.example.", 1, []byte{3}, expires))
	require.NoError(t, c.Release())

	reopened := startTestCacheFile(t, path, nil)
	_, _, found = reopened.LoadDNSCache("direct", "old.example.", 1)
	require.False(t, found)
	_, _, found = reopened.LoadDNSCache("remote", "pending.example.", 28)
	require.False(t, found)
	data, _, found := reopened.LoadDNSCache("direct", "new.example.", 1)
	require.True(t, found)
	require.Equal(t, []byte{3}, data)
	domain, found := reopened.FakeIPLoad(address)
	require.True(t, found)
	require.Equal(t, "fake.example", domain)
}
