//go:build unix

package mirage

import (
	"net"
	"syscall"
)

// isIdleConnAlive peeks without blocking; an idle Mirage server sends zero bytes,
// so anything other than EAGAIN/EWOULDBLOCK indicates Close, EOF, or reset.
func isIdleConnAlive(conn net.Conn) bool {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return true
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	alive := false
	ctrlErr := rc.Control(func(fd uintptr) {
		var buf [1]byte
		_, _, recvErr := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		alive = recvErr == syscall.EAGAIN || recvErr == syscall.EWOULDBLOCK
	})
	return ctrlErr == nil && alive
}
