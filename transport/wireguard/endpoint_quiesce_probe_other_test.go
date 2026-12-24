//go:build !windows

package wireguard

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

func udpPortHeld(port uint16) bool {
	conn, err := net.Dial("udp4", "127.0.0.1:"+strconv.Itoa(int(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err = conn.Write([]byte{0}); err != nil {
		return !errors.Is(err, syscall.ECONNREFUSED)
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = conn.Read(make([]byte, 1))
	return !errors.Is(err, syscall.ECONNREFUSED)
}
