package masque

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type countedStreamV4War struct {
	testStream
	closed chan struct{}
	closes atomic.Int32
}

func (s *countedStreamV4War) Read([]byte) (int, error) {
	<-s.closed
	return 0, io.EOF
}

func (s *countedStreamV4War) Close() error {
	if s.closes.Add(1) == 1 {
		close(s.closed)
	}
	return nil
}

func TestSessionCancelClosesStreamOnceV4War(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	stream := &countedStreamV4War{closed: make(chan struct{})}
	s := newSession(ctx, stream, &testSessionHandler{}, func() int { return PacketHeadroom })
	done := make(chan error, 1)
	go func() { done <- s.run() }()
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, int32(1), stream.closes.Load())
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not unblock capsule reader")
	}
}
