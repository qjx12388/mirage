//go:build linux

package tailnet

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func makeProtectedDialer(iface string, protectFD func(fd uintptr) error) *net.Dialer {
	if iface == "" && protectFD == nil {
		return &net.Dialer{}
	}
	return &net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				if iface != "" {
					if err := unix.BindToDevice(int(fd), iface); err != nil {
						ctlErr = err
						return
					}
				}
				if protectFD != nil {
					ctlErr = protectFD(fd)
				}
			}); err != nil {
				return err
			}
			return ctlErr
		},
	}
}
