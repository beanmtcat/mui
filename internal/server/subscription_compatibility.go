package server

import (
	"net/http"

	"mui/internal/shared"
	"mui/internal/shared/subconv"
)

// Check draft members against the same client rules as downloads, without
// decrypting credentials or requiring an Agent to have applied a draft.
func (a *App) subscriptionCompatibility(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NodeIDs  []string `json:"nodeIds"`
		RouteIDs []string `json:"routeIds"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	world, err := a.loadRouteWorld()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	warnings := map[string][]string{}
	targets := subconv.Formats()
	check := func(n shared.Node) {
		server := world.servers[n.ServerID]
		proxy := subconv.Normalize(shared.SubscriptionItem{Node: n, Server: server})
		if !shared.SharedSubscriptionPassword(n) {
			proxy.SS.MultiUser = n.Protocol == "ss"
			if n.Protocol == "snell" && (n.ShadowTLSHost == "" || !server.ShadowTLSAuth) {
				proxy.Snell.UserKey = "present"
			}
		}
		if n.ShadowTLSHost != "" {
			proxy.ShadowTLS.Password = "present"
		}
		for _, target := range targets {
			renderer, _ := subconv.Lookup(target)
			if err := renderer.Check(proxy); err != nil {
				warnings[target] = append(warnings[target], n.Name+"："+err.Error())
			}
		}
	}
	seen := map[string]bool{}
	for _, id := range in.NodeIDs {
		if n, ok := world.nodes[id]; ok && !seen[id] {
			seen[id] = true
			check(n)
		}
	}
	selected := make(map[string]bool, len(in.RouteIDs))
	for _, id := range in.RouteIDs {
		selected[id] = true
	}
	for _, rt := range world.routes {
		if n, ok := world.nodes[rt.NodeID]; selected[rt.ID] && ok {
			n.Name, n.Port = rt.Name, rt.Port
			n.PublishAddress = routeClientAddress(rt, world.servers[rt.EntryServerID])
			check(n)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, warnings)
}
