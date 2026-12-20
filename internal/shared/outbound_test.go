package shared

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNodeOutboundValidation(t *testing.T) {
	for _, name := range []string{"", "ppp0", "eth0", "enp1s0.123", "wg-test_1"} {
		if err := ValidateOutboundInterface(name); err != nil {
			t.Fatalf("valid interface %q: %v", name, err)
		}
	}
	for _, name := range []string{".", "..", "this-name-is-too-long", "eth0/1", "eth0;id", "ppp0\n", " ppp0", "网卡"} {
		if err := ValidateOutboundInterface(name); err == nil {
			t.Fatalf("accepted invalid interface %q", name)
		}
	}
	for _, n := range []Node{{OutboundMode: "other"}, {OutboundMode: "interface"}, {OutboundMode: "system", OutboundInterface: "ppp0"}, {OutboundInterface: "ppp0"}} {
		if err := ValidateNodeOutbound(n); err == nil {
			t.Fatalf("accepted invalid selection %+v", n)
		}
	}
}

func TestOutboundDefaultOverridesAndShadowTLS(t *testing.T) {
	var nodes []ManagedNode
	for i, settings := range []Node{
		{}, {OutboundMode: "system"}, {OutboundMode: "interface", OutboundInterface: "eth0"},
		{OutboundMode: "interface", OutboundInterface: "eth0"},
		{Protocol: "snell", SnellVersion: 6, SnellPort: 23001, ShadowTLSHost: "example.com", OutboundMode: "interface", OutboundInterface: "wg0"},
	} {
		settings.ID = string(rune('a' + i))
		settings.Name = settings.ID
		settings.Enabled = true
		settings.Port = 53000 + i
		settings.Listen = "0.0.0.0"
		if settings.Protocol == "" {
			settings.Protocol = "ss"
			settings.Method = "aes-256-gcm"
		}
		nodes = append(nodes, ManagedNode{Node: settings, Password: "a-test-password", ShadowTLSPassword: "a-shadow-password"})
	}
	nodes = append(nodes, ManagedNode{Node: Node{ID: "disabled", OutboundMode: "interface", OutboundInterface: "absent0"}})
	raw, err := SingBoxConfig(nodes, "/certs", "ppp0")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []struct {
			Tag       string `json:"tag"`
			Interface string `json:"bind_interface"`
		} `json:"outbounds"`
		Route struct {
			Final string `json:"final"`
			Rules []struct {
				Inbound  []string `json:"inbound"`
				Outbound string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Outbounds) != 4 || cfg.Outbounds[0].Interface != "ppp0" || cfg.Route.Final != "direct" {
		t.Fatalf("wrong defaults/deduplication: %s", raw)
	}
	tags := map[string]string{}
	for _, o := range cfg.Outbounds {
		tags[o.Tag] = o.Interface
	}
	got := map[string]string{}
	for _, r := range cfg.Route.Rules {
		got[r.Inbound[0]] = tags[r.Outbound]
	}
	want := map[string]string{"node-b": "", "node-c": "eth0", "node-d": "eth0", "node-e": "wg0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes %v != %v", got, want)
	}
	if strings.Contains(string(raw), "absent0") {
		t.Fatal("disabled node emitted interface")
	}
	found := false
	for _, in := range cfg.Inbounds {
		if in["type"] == "shadowtls" {
			found = true
			if in["detour"] != "node-e" || in["handshake"].(map[string]any)["bind_interface"] != nil {
				t.Fatalf("ShadowTLS handshake must use system routing; Snell payload retains its selected outbound: %+v", in)
			}
		}
	}
	if !found {
		t.Fatal("missing ShadowTLS")
	}
	if got := OutboundInterfaces(nodes, "ppp0"); !reflect.DeepEqual(got, []string{"eth0", "ppp0", "wg0"}) {
		t.Fatal(got)
	}
	// No configured binding retains the original single direct outbound.
	raw, err = SingBoxConfig(nodes[:1], "/certs")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "bind_interface") || strings.Contains(string(raw), `"rules"`) {
		t.Fatal(string(raw))
	}
}

func TestOutboundIPValidation(t *testing.T) {
	for _, ip := range []string{"", "not-an-address", "127.0.0.1", "0.0.0.0", "169.254.0.2", "192.0.2.1/32", "::", "fe80::1", "::ffff:192.0.2.3", "ff02::1", "2001:db8::1%eth0"} {
		if err := ValidateNodeOutbound(Node{OutboundMode: "ip", OutboundIP: ip}); err == nil {
			t.Errorf("accepted %q", ip)
		}
	}
	for _, n := range []Node{
		{OutboundMode: "interface", OutboundInterface: "eth0", OutboundIP: "192.0.2.1"},
		{OutboundMode: "ip", OutboundInterface: "eth0", OutboundIP: "192.0.2.1"},
		{OutboundMode: "ip", OutboundNodeID: "upstream", OutboundIP: "192.0.2.1"},
		{OutboundIP: "192.0.2.1"},
	} {
		if err := ValidateNodeOutbound(n); err == nil {
			t.Errorf("accepted mixed modes %+v", n)
		}
	}
}

func TestOutboundIPRouting(t *testing.T) {
	addresses := []string{"192.0.2.15", "192.0.2.89", "192.0.2.15", "2001:db8::1"}
	var nodes []ManagedNode
	for i, ip := range addresses {
		nodes = append(nodes, ManagedNode{Node: Node{ID: string(rune('a' + i)), Protocol: "ss", Method: "aes-256-gcm", Port: 50001 + i, Enabled: true, OutboundMode: "ip", OutboundIP: ip}, Password: "test-password"})
	}
	nodes[0].Node.BlockedDomains = []string{"example.com"}
	for _, def := range []string{"", "ppp0"} {
		raw, err := SingBoxConfig(nodes, "", def)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Outbounds []map[string]string
			Route     struct {
				Rules []struct {
					Inbound                    []string
					Action, Outbound, Strategy string
					IPVersion                  int `json:"ip_version"`
				}
			}
		}
		if err = json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Outbounds) != 4 || cfg.Outbounds[0]["bind_interface"] != def || len(cfg.Route.Rules) != 14 || cfg.Route.Rules[1].Action != "reject" {
			t.Fatalf("unexpected outbounds or domain rules %s", raw)
		}
		for i, ip := range addresses {
			field, strategy, reject := "inet4_bind_address", "ipv4_only", 6
			if i == 3 {
				field, strategy, reject = "inet6_bind_address", "ipv6_only", 4
			}
			rules := cfg.Route.Rules[2+3*i : 2+3*(i+1)]
			for _, r := range rules {
				if len(r.Inbound) != 1 || r.Inbound[0] != "node-"+nodes[i].Node.ID {
					t.Fatalf("wrong inbound: %+v", r)
				}
			}
			if rules[0].Action != "resolve" || rules[0].Strategy != strategy || rules[1].Action != "reject" || rules[1].IPVersion != reject || rules[2].Action != "route" {
				t.Fatalf("family guard missing for %s: %+v", ip, rules)
			}
			found := false
			for _, o := range cfg.Outbounds[1:] {
				if o["tag"] == rules[2].Outbound {
					found = o["type"] == "direct" && o[field] == ip && o["bind_interface"] == ""
				}
			}
			if !found {
				t.Fatalf("no bound outbound for %s: %s", ip, raw)
			}
		}
	}
}
