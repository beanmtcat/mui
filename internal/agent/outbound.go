package agent

import (
	"fmt"
	"net"

	"mui/internal/shared"
)

// Keep all eligible addresses per device, including secondary /32s.
func outboundIPs(ifaces []localIfaceAddrs) []shared.InterfaceIP {
	seen := make(map[shared.InterfaceIP]bool)
	var result []shared.InterfaceIP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Name == "" || shared.ValidateOutboundInterface(iface.Name) != nil {
			continue
		}
		for _, addr := range iface.Addrs {
			binding := shared.InterfaceIP{Interface: iface.Name, IP: addr.Unmap().String()}
			if !seen[binding] && shared.ValidOutboundIP(binding.IP) {
				seen[binding] = true
				result = append(result, binding)
			}
		}
	}
	return result
}

// Run before changing any services, certificates, firewall rules or proxy.
// Device binding stays in sing-box: Agent traffic and forwards are untouched.
func checkOutboundInterfaces(state shared.DesiredState) error {
	for _, name := range shared.OutboundInterfaces(state.Nodes, state.OutboundInterface) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return fmt.Errorf("出口网卡 %q 不存在或不可读取：%w；未应用配置", name, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			return fmt.Errorf("出口网卡 %q 未启用；未应用配置", name)
		}
	}
	var ips []shared.InterfaceIP
	for _, item := range state.Nodes {
		n := item.Node
		if !n.Enabled || n.OutboundMode != "ip" {
			continue
		}
		if ips == nil {
			ips = outboundIPs(localInterfaces())
		}
		if !shared.HasOutboundIP(ips, n.OutboundIP) {
			return fmt.Errorf("节点 %q 的出口 IP %s 未绑定到已启用的本机网卡，未应用配置", n.Name, n.OutboundIP)
		}
	}
	return nil
}
