//go:build !windows

package byedpi

import "syscall"

func getsockoptInt(fd uintptr, level, opt int) (int, error) {
	return syscall.GetsockoptInt(int(fd), level, opt)
}

func setsockoptInt(fd uintptr, level, opt, value int) error {
	return syscall.SetsockoptInt(int(fd), level, opt, value)
}

func sendUrgent(fd uintptr, buf []byte) (int, error) {
	return syscall.SendmsgN(int(fd), buf, nil, nil, syscall.MSG_OOB)
}
