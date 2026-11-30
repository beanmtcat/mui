package server

import (
	"fmt"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	RouteHealthFault   = "fault"
	RouteHealthPartial = "partial"

	// Full-width parentheses are safe in Surge proxy names (no ',' or '=').
	SubscriptionFaultSuffix        = "（故障）"
	SubscriptionPartialFaultSuffix = "（部分故障）"
)

func applySubscriptionHealthSuffix(name, label string) string {
	switch label {
	case RouteHealthFault:
		return name + SubscriptionFaultSuffix
	case RouteHealthPartial:
		return name + SubscriptionPartialFaultSuffix
	default:
		return name
	}
}

func healthLabelRank(label string) int {
	switch label {
	case RouteHealthPartial:
		return 1
	case RouteHealthFault:
		return 2
	default:
		return 0
	}
}

func serverFaultReason(roleLabel string, s shared.Server) string {
	msg := fmt.Sprintf("%s %s 已标记故障", roleLabel, s.Name)
	if s.FaultMark != nil && s.FaultMark.Note != "" {
		msg += "：" + s.FaultMark.Note
	}
	return msg
}

// relayEdgeFaulty reports whether one directed edge from a previous hop to a
// target server is currently faulty. Manual overrides take precedence; missing,
// stale, offline, or upgrade-required reports are treated as unknown (not faulty)
// to avoid false positives, and degraded (slow) is not faulty.
func relayEdgeFaulty(edge shared.RelayEdge, hasEdge bool) bool {
	if !hasEdge {
		return false
	}
	if edge.Override != nil && edge.Override.State != "" {
		return edge.Override.State == shared.RelayDown
	}
	if edge.Availability != "" || edge.Reported == nil {
		return false
	}
	return edge.Reported.State == shared.RelayDown || edge.Reported.State == shared.RelayProbation
}

// routeHealthLabel evaluates a route's display health for both subscriptions and
// the admin route list. It returns "" (healthy/unknown), "partial", or "fault"
// along with human-readable reasons.
func routeHealthLabel(
	rt shared.Route,
	world routeWorld,
	overrides relayOverrides,
	now time.Time,
	downstream downstreamTopology,
) (string, []string) {
	if !rt.Enabled {
		return "", nil
	}
	edges := routeRelayEdges(rt, world, overrides, now, downstream)
	return routeHealthLabelFromEdges(rt, world, edges, now)
}

func routeHealthLabelFromEdges(
	rt shared.Route,
	world routeWorld,
	edges []shared.RelayEdge,
	now time.Time,
) (string, []string) {
	if !rt.Enabled {
		return "", nil
	}
	var faultReasons []string
	var partialReasons []string

	if entry, ok := world.servers[rt.EntryServerID]; ok && shared.ServerFaultActive(entry, now) {
		faultReasons = append(faultReasons, serverFaultReason("入口", entry))
	}
	node, hasNode := world.nodes[rt.NodeID]
	if hasNode {
		if exit, ok := world.servers[node.ServerID]; ok && shared.ServerFaultActive(exit, now) {
			faultReasons = append(faultReasons, serverFaultReason("落地", exit))
		}
	}

	edgeMap := make(map[relayLine]shared.RelayEdge, len(edges))
	for _, e := range edges {
		edgeMap[relayLine{e.FromServerID, e.ToServerID}] = e
	}

	memberFaulty := func(prevIDs []string, toID string) bool {
		if len(prevIDs) == 0 {
			return false
		}
		for _, fromID := range prevIDs {
			edge, ok := edgeMap[relayLine{fromID, toID}]
			if !relayEdgeFaulty(edge, ok) {
				return false
			}
		}
		return true
	}

	serverDisplayName := func(id string) string {
		if s, ok := world.servers[id]; ok && s.Name != "" {
			return s.Name
		}
		return id
	}

	prevIDs := []string{rt.EntryServerID}
	for i, hop := range rt.Hops {
		if len(hop.ServerIDs) == 0 {
			continue
		}
		var downNames []string
		for _, toID := range hop.ServerIDs {
			if memberFaulty(prevIDs, toID) {
				downNames = append(downNames, serverDisplayName(toID))
			}
		}
		if len(downNames) == len(hop.ServerIDs) {
			if len(downNames) == 1 {
				faultReasons = append(faultReasons, fmt.Sprintf("第 %d 跳 %s 不可用", i+1, downNames[0]))
			} else {
				faultReasons = append(faultReasons, fmt.Sprintf("第 %d 跳 %s 全部不可用", i+1, strings.Join(downNames, "、")))
			}
		} else if len(downNames) > 0 {
			partialReasons = append(partialReasons, fmt.Sprintf("第 %d 跳 %s 不可用（其余成员可用）", i+1, strings.Join(downNames, "、")))
		}
		prevIDs = hop.ServerIDs
	}

	if hasNode && memberFaulty(prevIDs, node.ServerID) {
		faultReasons = append(faultReasons, fmt.Sprintf("到落地 %s 的线路全部不可用", serverDisplayName(node.ServerID)))
	}

	if len(faultReasons) > 0 {
		return RouteHealthFault, append(faultReasons, partialReasons...)
	}
	if len(partialReasons) > 0 {
		return RouteHealthPartial, partialReasons
	}
	return "", nil
}
