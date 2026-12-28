//go:build with_gvisor && !no_tailscale

package route

import (
	"context"
	"strings"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/outbound"
)

func init() {
	Register(func(r chi.Router) {
		r.Get("/tailscale/peers", getTailscalePeers)
	})
}

func getTailscalePeers(w http.ResponseWriter, r *http.Request) {
	startIfNeeded := false
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("start"))) {
	case "1", "true", "yes":
		startIfNeeded = true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if name := strings.TrimSpace(r.URL.Query().Get("name")); name != "" {
		ts := outbound.GetTailscale(name)
		if ts == nil {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}
		render.JSON(w, r, ts.Snapshot(ctx, startIfNeeded))
		return
	}

	nodes := outbound.ListTailscaleSnapshots(ctx, startIfNeeded)
	render.JSON(w, r, render.M{
		"nodes": nodes,
	})
}
