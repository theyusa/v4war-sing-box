//go:build windows

package byedpi

import "syscall"

func getsockoptInt(fd uintptr, level, opt int) (int, error) {
	return syscall.GetsockoptInt(syscall.Handle(fd), level, opt)
}

func setsockoptInt(fd uintptr, level, opt, value int) error {
	return syscall.SetsockoptInt(syscall.Handle(fd), level, opt, value)
}

func sendUrgent(fd uintptr, buf []byte) (int, error) {
	var n uint32
	data := syscall.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
	err := syscall.WSASend(syscall.Handle(fd), &data, 1, &n, 1, nil, nil)
	return int(n), err
}
