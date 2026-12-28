//go:build darwin

package tailnet

import (
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func makeProtectedDialer(iface string, protectFD func(fd uintptr) error) *net.Dialer {
	if iface == "" && protectFD == nil {
		return &net.Dialer{}
	}
	var ifIdx int
	if iface != "" {
		if ni, err := net.InterfaceByName(iface); err == nil {
			ifIdx = ni.Index
		}
	}
	return &net.Dialer{
		Control: func(network, _ string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				if ifIdx > 0 {
					if strings.HasSuffix(network, "6") {
						ctlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifIdx)
					} else {
						ctlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx)
					}
					if ctlErr != nil {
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
