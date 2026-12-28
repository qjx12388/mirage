//go:build !with_gvisor || no_tailscale

package provider

import (
	"errors"
	"time"

	P "github.com/metacubex/mihomo/constant/provider"
)

func NewTailscaleProvider(string, string, time.Duration, *HealthCheck) (P.ProxyProvider, error) {
	return nil, errors.New("tailscale proxy-provider requires building with -tags with_gvisor and without no_tailscale")
}
