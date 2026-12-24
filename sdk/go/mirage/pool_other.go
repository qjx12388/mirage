//go:build !unix

package mirage

import "net"

func isIdleConnAlive(_ net.Conn) bool {
	return true
}
