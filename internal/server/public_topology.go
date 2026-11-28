package server

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	forwardRateFreshness = 90 * time.Second
	forwardRateMaxWindow = 5 * time.Minute
	maxForwardRateStates = 4096
)

type forwardRateState struct {
	instanceID string
	lastUp     int64
	lastDown   int64
	lastAt     time.Time
	upBps      int64
	downBps    int64
}

type forwardRateSnapshot struct {
	upBps   int64
	downBps int64
}

type PublicTopologyArc struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Status    string `json:"status"`
	FlowBps   int64  `json:"flowBps"`
	UpBps     int64  `json:"upBps"`
	DownBps   int64  `json:"downBps"`
	LatencyMs *int   `json:"latencyMs,omitempty"`
}

type PublicTopologyResponse struct {
	GeneratedAt time.Time           `json:"generatedAt"`
	ShowLatency bool                `json:"showLatency"`
	Arcs        []PublicTopologyArc `json:"arcs"`
}

func forwardRateKey(serverID, forwardID string) string {
	return serverID + "\x00" + forwardID
}

// recordForwardTrafficRates tracks lightweight in-memory per-forward throughput
// (bytes/sec) from Agent ForwardTraffic counter deltas. Entries are keyed by
// (serverID, forwardID) so an Agent can only influence forwards it owns.
func (a *App) recordForwardTrafficRates(serverID string, points []shared.ForwardTrafficPoint, now time.Time) {
	if serverID == "" || len(points) == 0 {
		return
	}
	a.forwardRateMu.Lock()
	defer a.forwardRateMu.Unlock()
	if a.forwardRates == nil {
		a.forwardRates = make(map[string]forwardRateState)
	}
	for _, p := range points {
		if p.ForwardID == "" || p.InstanceID == "" || p.Uplink < 0 || p.Downlink < 0 {
			continue
		}
		key := forwardRateKey(serverID, p.ForwardID)
		prev, ok := a.forwardRates[key]
		if !ok || prev.instanceID != p.InstanceID {
			a.forwardRates[key] = forwardRateState{
				instanceID: p.InstanceID,
				lastUp:     p.Uplink,
				lastDown:   p.Downlink,
				lastAt:     now,
				upBps:      0,
				downBps:    0,
			}
			continue
		}
		dt := now.Sub(prev.lastAt)
		if dt <= 0 {
			if p.Uplink > prev.lastUp {
				prev.lastUp = p.Uplink
			}
			if p.Downlink > prev.lastDown {
				prev.lastDown = p.Downlink
			}
			a.forwardRates[key] = prev
			continue
		}
		if dt > forwardRateMaxWindow {
			a.forwardRates[key] = forwardRateState{
				instanceID: p.InstanceID,
				lastUp:     p.Uplink,
				lastDown:   p.Downlink,
				lastAt:     now,
				upBps:      0,
				downBps:    0,
			}
			continue
		}
		secs := dt.Seconds()
		var upBps, downBps int64
		if p.Uplink >= prev.lastUp {
			upBps = int64(math.Round(float64(p.Uplink-prev.lastUp) / secs))
			if upBps < 0 {
				upBps = 0
			}
		}
		if p.Downlink >= prev.lastDown {
			downBps = int64(math.Round(float64(p.Downlink-prev.lastDown) / secs))
			if downBps < 0 {
				downBps = 0
			}
		}
		a.forwardRates[key] = forwardRateState{
			instanceID: p.InstanceID,
			lastUp:     p.Uplink,
			lastDown:   p.Downlink,
			lastAt:     now,
			upBps:      upBps,
			downBps:    downBps,
		}
	}
	if len(a.forwardRates) > maxForwardRateStates {
		for k, v := range a.forwardRates {
			if now.Sub(v.lastAt) > forwardRateMaxWindow {
				delete(a.forwardRates, k)
			}
		}
	}
}

func (a *App) snapshotForwardRates(now time.Time) map[string]forwardRateSnapshot {
	a.forwardRateMu.Lock()
	defer a.forwardRateMu.Unlock()
	if len(a.forwardRates) == 0 {
		return nil
	}
	out := make(map[string]forwardRateSnapshot, len(a.forwardRates))
	for k, v := range a.forwardRates {
		age := now.Sub(v.lastAt)
		if age > forwardRateMaxWindow {
			delete(a.forwardRates, k)
			continue
		}
		if age <= forwardRateFreshness && (v.upBps > 0 || v.downBps > 0) {
			out[k] = forwardRateSnapshot{upBps: v.upBps, downBps: v.downBps}
		}
	}
	return out
}

func (a *App) publicTopology(w http.ResponseWriter, r *http.Request) {
	cfg, ok := a.checkPublicStatusGate(w, r)
	if !ok {
		return
	}
	if !cfg.ShowTopology {
		http.NotFound(w, r)
		return
	}
	body, err := a.cachedPublicSnapshot("topology", &a.statusTopologyBody, &a.statusTopologyExpires, &a.statusTopologyBuilds, func(now time.Time) ([]byte, error) {
		return a.buildPublicTopologySnapshot(cfg, now)
	})
	if err != nil {
		errorJSON(w, 500, "internal error")
		return
	}
	writeCachedJSONBytes(w, "public, max-age=2", body)
}

type topoHealth int

const (
	topoHealthNormal topoHealth = iota
	topoHealthDegraded
	topoHealthDown
)

func (h topoHealth) String() string {
	switch h {
	case topoHealthDegraded:
		return "degraded"
	case topoHealthDown:
		return "down"
	default:
		return "normal"
	}
}

type topoPathState struct {
	health     topoHealth
	latencyMs  int
	hasLatency bool
}

func combineSequentialPath(a, b topoPathState) topoPathState {
	h := a.health
	if b.health > h {
		h = b.health
	}
	out := topoPathState{health: h}
	if a.hasLatency && b.hasLatency {
		out.hasLatency = true
		out.latencyMs = a.latencyMs + b.latencyMs
	}
	return out
}

func mergeParallelPath(cur, cand topoPathState, exists bool) topoPathState {
	if !exists {
		return cand
	}
	if cand.health < cur.health {
		return cand
	}
	if cand.health > cur.health {
		return cur
	}
	if cand.hasLatency && (!cur.hasLatency || cand.latencyMs < cur.latencyMs) {
		cur.hasLatency = true
		cur.latencyMs = cand.latencyMs
	}
	return cur
}

type topoCorridorAgg struct {
	fromID     string
	toID       string
	health     topoHealth
	hasHealth  bool
	upBps      int64
	downBps    int64
	latencyMs  int
	hasLatency bool
}

func (a *App) buildPublicTopologySnapshot(cfg storedStatusPageSettings, now time.Time) ([]byte, error) {
	world, err := a.loadRouteWorld()
	if err != nil {
		return nil, err
	}
	overrides, err := a.Store.relayOverrides()
	if err != nil {
		return nil, err
	}
	downstream := world.downstreamHints(now, true)
	_, _, routeErrors := world.desiredRouteForwards()
	routeCycleMap, err := a.Store.RouteCycleTrafficMap(world.routes, world.servers, now)
	if err != nil {
		return nil, err
	}

	samples := a.copyLatestMonitorSamples()
	fwdRates := a.snapshotForwardRates(now)

	visible := make(map[string]shared.Server)
	onlineMap := make(map[string]bool, len(world.servers))
	for id, srv := range world.servers {
		entry, hasSample := samples[id]
		onlineMap[id] = publicServerOnline(srv, entry, hasSample, now)
		if srv.PublicVisible && srv.Status != "revoked" {
			visible[id] = srv
		}
	}

	corridors := make(map[[2]string]*topoCorridorAgg)

	for _, rt := range world.routes {
		if !rt.Enabled {
			continue
		}
		node, ok := world.nodes[rt.NodeID]
		if !ok || node.ServerID == "" {
			continue
		}

		rtStatus := routeStatus(rt, world.forwards)
		rtPaused := routeCycleMap[rt.ID].AutoPaused
		rtErr := routeErrors[rt.ID] != "" || rtStatus == "error"
		rtPending := rtStatus == "pending"

		latMap := make(map[[2]string]shared.RouteEdgeLatency)
		for _, el := range routeEdgeLatencies(rt, world, now) {
			latMap[[2]string{el.FromServerID, el.ToServerID}] = el
		}
		relayMap := make(map[[2]string]shared.RelayEdge)
		for _, re := range routeRelayEdges(rt, world, overrides, now, downstream) {
			relayMap[[2]string{re.FromServerID, re.ToServerID}] = re
		}

		// Estimate real-time directional route throughput (Uplink = from->to, Downlink = to->from)
		// from the entry server's forwarders, falling back to the highest-reporting hop server.
		var entryFlow forwardRateSnapshot
		hopServerFlow := make(map[string]forwardRateSnapshot)
		for _, f := range world.forwards {
			if f.Deleting || !forwardBelongsToRoute(f, rt.ID) {
				continue
			}
			rate, ok := fwdRates[forwardRateKey(f.ServerID, f.ID)]
			if !ok || (rate.upBps <= 0 && rate.downBps <= 0) {
				continue
			}
			if f.ServerID == rt.EntryServerID {
				entryFlow.upBps += rate.upBps
				entryFlow.downBps += rate.downBps
			} else {
				cur := hopServerFlow[f.ServerID]
				cur.upBps += rate.upBps
				cur.downBps += rate.downBps
				hopServerFlow[f.ServerID] = cur
			}
		}
		routeFlow := entryFlow
		if routeFlow.upBps == 0 && routeFlow.downBps == 0 {
			for _, v := range hopServerFlow {
				if v.upBps+v.downBps > routeFlow.upBps+routeFlow.downBps {
					routeFlow = v
				}
			}
		}

		// Build ordered stage groups: entry -> hop groups -> exit server.
		groups := make([][]string, 0, len(rt.Hops)+2)
		groups = append(groups, []string{rt.EntryServerID})
		for _, hop := range rt.Hops {
			if len(hop.ServerIDs) > 0 {
				groups = append(groups, hop.ServerIDs)
			}
		}
		groups = append(groups, []string{node.ServerID})

		hopEval := func(u, v string) topoPathState {
			st := topoPathState{health: topoHealthNormal}
			if rtErr || rtPaused {
				st.health = topoHealthDown
			} else if rtPending {
				st.health = topoHealthDegraded
			}
			if uSrv, ok := world.servers[u]; ok && !shared.NoAgentManaged(uSrv) && !onlineMap[u] {
				st.health = topoHealthDown
			}
			if vSrv, ok := world.servers[v]; ok && !shared.NoAgentManaged(vSrv) && !onlineMap[v] {
				st.health = topoHealthDown
			}
			if re, ok := relayMap[[2]string{u, v}]; ok {
				if re.Override != nil {
					switch re.Override.State {
					case shared.RelayDown:
						st.health = topoHealthDown
					case shared.RelayDegraded:
						if st.health < topoHealthDegraded {
							st.health = topoHealthDegraded
						}
					}
				} else if re.Reported != nil {
					switch re.Reported.State {
					case shared.RelayDown:
						st.health = topoHealthDown
					case shared.RelayDegraded, shared.RelayProbation:
						if st.health < topoHealthDegraded {
							st.health = topoHealthDegraded
						}
					}
				}
				if re.DownstreamFlapping && st.health < topoHealthDegraded {
					st.health = topoHealthDegraded
				}
			}
			if el, ok := latMap[[2]string{u, v}]; ok {
				if !el.OK {
					st.health = topoHealthDown
				} else if el.TCPMs >= 0 {
					st.hasLatency = true
					st.latencyMs = int(el.TCPMs)
				}
			}
			return st
		}

		// Stage-by-stage folding: hidden intermediate servers carry ancestor public
		// servers forward, emitting direct logical arcs between consecutive public
		// servers along the route without leaking any hidden hop.
		curReach := make(map[string]map[string]topoPathState)
		if _, isVis := visible[rt.EntryServerID]; isVis {
			curReach[rt.EntryServerID] = map[string]topoPathState{
				rt.EntryServerID: {health: topoHealthNormal, hasLatency: true, latencyMs: 0},
			}
		}

		routeEmitted := make(map[[2]string]topoPathState)
		for k := 0; k < len(groups)-1; k++ {
			nextReach := make(map[string]map[string]topoPathState)
			for _, u := range groups[k] {
				sources := curReach[u]
				for _, v := range groups[k+1] {
					if u == "" || v == "" {
						continue
					}
					_, vVis := visible[v]
					edgeSt := hopEval(u, v)

					for pubSrc, srcSt := range sources {
						combined := combineSequentialPath(srcSt, edgeSt)
						if vVis {
							if pubSrc != v {
								pair := [2]string{pubSrc, v}
								prev, exists := routeEmitted[pair]
								routeEmitted[pair] = mergeParallelPath(prev, combined, exists)
							}
						} else {
							if nextReach[v] == nil {
								nextReach[v] = make(map[string]topoPathState)
							}
							prev, exists := nextReach[v][pubSrc]
							nextReach[v][pubSrc] = mergeParallelPath(prev, combined, exists)
						}
					}

					// Every public server reached starts a fresh anchor for downstream stages.
					if vVis {
						if nextReach[v] == nil {
							nextReach[v] = make(map[string]topoPathState)
						}
						nextReach[v][v] = topoPathState{health: topoHealthNormal, hasLatency: true, latencyMs: 0}
					}
				}
			}
			curReach = nextReach
		}

		if len(routeEmitted) == 0 {
			continue
		}

		// Attribute route forward throughput proportionally across emitted corridors
		// (for typical single entry->exit or chained public hops, each corridor carries
		// the full flow along the chain; if a stage fans out to N parallel public servers,
		// split by out-degree from each pubSrc).
		outDeg := make(map[string]int)
		for pair := range routeEmitted {
			outDeg[pair[0]]++
		}
		for pair, st := range routeEmitted {
			agg := corridors[pair]
			if agg == nil {
				agg = &topoCorridorAgg{fromID: pair[0], toID: pair[1]}
				corridors[pair] = agg
			}
			merged := mergeParallelPath(
				topoPathState{health: agg.health, latencyMs: agg.latencyMs, hasLatency: agg.hasLatency},
				st,
				agg.hasHealth,
			)
			agg.health = merged.health
			agg.latencyMs = merged.latencyMs
			agg.hasLatency = merged.hasLatency
			agg.hasHealth = true
			if st.health != topoHealthDown && (routeFlow.upBps > 0 || routeFlow.downBps > 0) {
				div := outDeg[pair[0]]
				if div < 1 {
					div = 1
				}
				agg.upBps += routeFlow.upBps / int64(div)
				agg.downBps += routeFlow.downBps / int64(div)
			}
		}
	}

	// Count active incident corridors per public server for directional NIC fallback estimation.
	activeDeg := make(map[string]int)
	for _, agg := range corridors {
		fromSrv := visible[agg.fromID]
		toSrv := visible[agg.toID]
		if (!shared.NoAgentManaged(fromSrv) && !onlineMap[agg.fromID]) || (!shared.NoAgentManaged(toSrv) && !onlineMap[agg.toID]) {
			agg.health = topoHealthDown
			agg.upBps = 0
			agg.downBps = 0
		}
		if agg.health != topoHealthDown {
			activeDeg[agg.fromID]++
			activeDeg[agg.toID]++
		} else {
			agg.upBps = 0
			agg.downBps = 0
		}
	}

	arcs := make([]PublicTopologyArc, 0, len(corridors))
	for _, agg := range corridors {
		upBps := agg.upBps
		downBps := agg.downBps
		if agg.health != topoHealthDown && upBps == 0 && downBps == 0 {
			fromSample, hasFrom := samples[agg.fromID]
			toSample, hasTo := samples[agg.toID]
			var fromUpShare, fromDownShare int64
			var toInShare, toOutShare int64
			fromHasAgent := hasFrom && !shared.NoAgentManaged(visible[agg.fromID]) && activeDeg[agg.fromID] > 0
			toHasAgent := hasTo && !shared.NoAgentManaged(visible[agg.toID]) && activeDeg[agg.toID] > 0
			if fromHasAgent {
				deg := int64(activeDeg[agg.fromID])
				if fromSample.sample.NetUp > 0 {
					fromUpShare = fromSample.sample.NetUp / deg
				}
				if fromSample.sample.NetDown > 0 {
					fromDownShare = fromSample.sample.NetDown / deg
				}
			}
			if toHasAgent {
				deg := int64(activeDeg[agg.toID])
				// Outbound (from->to) arrives as NetDown on to; return (to->from) leaves as NetUp on to.
				if toSample.sample.NetDown > 0 {
					toInShare = toSample.sample.NetDown / deg
				}
				if toSample.sample.NetUp > 0 {
					toOutShare = toSample.sample.NetUp / deg
				}
			}
			switch {
			case fromHasAgent && toHasAgent:
				if fromUpShare > 0 && toInShare > 0 {
					upBps = min(fromUpShare, toInShare)
				}
				if fromDownShare > 0 && toOutShare > 0 {
					downBps = min(fromDownShare, toOutShare)
				}
			case fromHasAgent && shared.NoAgentManaged(visible[agg.toID]):
				upBps = fromUpShare
				downBps = fromDownShare
			case toHasAgent && shared.NoAgentManaged(visible[agg.fromID]):
				upBps = toInShare
				downBps = toOutShare
			}
		}

		fromPub := a.Store.Fingerprint("status-page", agg.fromID)
		toPub := a.Store.Fingerprint("status-page", agg.toID)
		arcID := a.Store.Fingerprint("status-topology-arc", agg.fromID+"->"+agg.toID)
		if len(arcID) > 16 {
			arcID = arcID[:16]
		}
		item := PublicTopologyArc{
			ID:      arcID,
			From:    fromPub,
			To:      toPub,
			Status:  agg.health.String(),
			FlowBps: upBps + downBps,
			UpBps:   upBps,
			DownBps: downBps,
		}
		if cfg.TopologyShowLatency && agg.health != topoHealthDown && agg.hasLatency {
			ms := agg.latencyMs
			item.LatencyMs = &ms
		}
		arcs = append(arcs, item)
	}

	slices.SortFunc(arcs, func(x, y PublicTopologyArc) int {
		if x.From != y.From {
			return strings.Compare(x.From, y.From)
		}
		return strings.Compare(x.To, y.To)
	})

	resp := PublicTopologyResponse{
		GeneratedAt: now,
		ShowLatency: cfg.TopologyShowLatency,
		Arcs:        arcs,
	}
	return json.Marshal(resp)
}
