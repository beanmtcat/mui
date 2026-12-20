package server

import (
	"fmt"

	"mui/internal/shared"
)

func reportedOutboundIPs(ips []shared.InterfaceIP) []shared.InterfaceIP {
	var result []shared.InterfaceIP
	seen := make(map[shared.InterfaceIP]bool)
	for _, binding := range ips[:min(len(ips), shared.MaxOutboundIPs)] {
		if binding.Interface == "" || shared.ValidateOutboundInterface(binding.Interface) != nil || !shared.ValidOutboundIP(binding.IP) || seen[binding] {
			continue
		}
		seen[binding] = true
		result = append(result, binding)
	}
	return result
}

func (a *App) checkNodeEgress(server shared.Server, n *shared.Node) error {
	if n.OutboundMode != "ip" {
		return a.checkNodeUpstream(server, n)
	}
	return checkNodeOutboundIP(server, *n)
}

func checkNodeOutboundIP(server shared.Server, n shared.Node) error {
	if !n.Enabled && !shared.NoAgentManaged(server) {
		return nil
	}
	if shared.NoAgentManaged(server) || !server.OutboundIPSupport {
		return fmt.Errorf("指定出口 IP 需要在线管理的服务器，请升级 Agent 至 %s 或更高版本并等待上报", shared.OutboundIPMinAgent)
	}
	if !shared.HasOutboundIP(server.OutboundIPs, n.OutboundIP) {
		return fmt.Errorf("出口 IP %q 不在该服务器最近上报的网卡地址中", n.OutboundIP)
	}
	return nil
}

func outboundBindingRequired(server shared.Server, nodes []shared.Node) bool {
	if server.OutboundInterface != "" {
		return true
	}
	for _, n := range nodes {
		if !n.Deleting && n.Enabled && shared.EffectiveOutboundInterface(n, server.OutboundInterface) != "" {
			return true
		}
	}
	return false
}

func (a *App) markOutboundChangePending(before, after shared.Server) error {
	nodes, err := a.Store.Nodes(after.ID)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if !n.Enabled || n.Deleting || shared.EffectiveOutboundInterface(n, before.OutboundInterface) == shared.EffectiveOutboundInterface(n, after.OutboundInterface) {
			continue
		}
		n.Status, n.Error = "pending", ""
		// Only metadata changes: encrypted credentials remain untouched.
		if _, err = a.Store.DB.Exec(`UPDATE mui_nodes SET data=$1 WHERE id=$2`, Marshal(n), n.ID); err != nil {
			return err
		}
	}
	return nil
}
