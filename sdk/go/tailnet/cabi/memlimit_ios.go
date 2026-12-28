//go:build ios

package main

import "runtime/debug"

func init() {
	// Keep embedded tsnet + Go runtime well under iOS NEPacketTunnelProvider's 50 MiB jetsam limit.
	debug.SetMemoryLimit(24 << 20)
	debug.SetGCPercent(20)
}
