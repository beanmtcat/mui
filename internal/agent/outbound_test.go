package agent

import (
	"mui/internal/shared"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestOutboundInterfacePreflight(t *testing.T) {
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	name := ""
	for _, iface := range all {
		if iface.Flags&net.FlagUp != 0 {
			name = iface.Name
			break
		}
	}
	if name == "" {
		t.Skip("no enabled network interface")
	}
	state := shared.DesiredState{OutboundInterface: name}
	if err := checkOutboundInterfaces(state); err != nil {
		t.Fatal(err)
	}
	state.OutboundInterface = "mui-absent0"
	if err := checkOutboundInterfaces(state); err == nil {
		t.Fatal("accepted nonexistent default interface")
	}
	state.OutboundInterface = ""
	state.Nodes = []shared.ManagedNode{{Node: shared.Node{Enabled: true, OutboundMode: "interface", OutboundInterface: "mui-absent0"}}}
	if err := checkOutboundInterfaces(state); err == nil {
		t.Fatal("accepted nonexistent node interface")
	}
	state.Nodes[0].Node.Enabled = false
	if err := checkOutboundInterfaces(state); err != nil {
		t.Fatalf("disabled override prevented apply: %v", err)
	}
	state.OutboundInterface = "../bad"
	if err := ValidateDesired(state); err == nil {
		t.Fatal("invalid server interface accepted by validator")
	}
}

func TestOutboundIPsPerDevice(t *testing.T) {
	ips := outboundIPs([]localIfaceAddrs{
		{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.15"), netip.MustParseAddr("192.0.2.89"), netip.MustParseAddr("192.0.2.15"), netip.MustParseAddr("fe80::1")}},
		{Name: "eth1", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.30")}},
		{Name: "eth2", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.31")}},
	})
	want := []shared.InterfaceIP{{Interface: "eth0", IP: "192.0.2.15"}, {Interface: "eth0", IP: "192.0.2.89"}, {Interface: "eth1", IP: "2001:db8::1"}}
	if !slices.Equal(ips, want) {
		t.Fatalf("got %+v, want %+v", ips, want)
	}
	state := shared.DesiredState{Nodes: []shared.ManagedNode{{Node: shared.Node{Enabled: true, OutboundMode: "ip", OutboundIP: "127.0.0.1"}}}}
	if err := checkOutboundInterfaces(state); err == nil {
		t.Fatal("accepted unavailable source IP")
	}
	state.Nodes[0].Node.Enabled = false
	if err := checkOutboundInterfaces(state); err != nil {
		t.Fatal(err)
	}
}
