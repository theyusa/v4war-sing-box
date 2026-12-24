package wireguard

import (
	"encoding/binary"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var quiesceUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

func udpPortHeld(port uint16) bool {
	// UDP_TABLE_OWNER_PID: IPv4 rows are 12 bytes, IPv6 rows 28 bytes.
	for _, family := range []struct{ af, rowSize, portOffset, pidOffset int }{
		{2, 12, 4, 8}, {23, 28, 20, 24},
	} {
		size := uint32(0)
		r, _, _ := quiesceUDPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family.af), 1, 0)
		if r != 122 && r != 0 {
			panic(fmt.Sprintf("GetExtendedUdpTable size: %d", r))
		}
		for {
			if size < 4 {
				panic("invalid UDP table size")
			}
			buf := make([]byte, size)
			r, _, _ = quiesceUDPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family.af), 1, 0)
			if r == 122 {
				continue
			}
			if r != 0 {
				panic(fmt.Sprintf("GetExtendedUdpTable: %d", r))
			}
			count := int(binary.LittleEndian.Uint32(buf[:4]))
			if count > (len(buf)-4)/family.rowSize {
				panic("invalid UDP table row count")
			}
			for i := 0; i < count; i++ {
				row := buf[4+i*family.rowSize:]
				if binary.BigEndian.Uint16(row[family.portOffset:]) == port && binary.LittleEndian.Uint32(row[family.pidOffset:]) == uint32(os.Getpid()) {
					return true
				}
			}
			break
		}
	}
	return false
}
