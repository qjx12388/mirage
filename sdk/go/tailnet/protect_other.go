//go:build !linux && !darwin

package tailnet

import (
	"net"
	"syscall"
)

func makeProtectedDialer(_ string, protectFD func(fd uintptr) error) *net.Dialer {
	if protectFD == nil {
		return &net.Dialer{}
	}
	return &net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				ctlErr = protectFD(fd)
			}); err != nil {
				return err
			}
			return ctlErr
		},
	}
}
