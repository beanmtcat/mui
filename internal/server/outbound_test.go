package server

import (
	"encoding/json"
	"mui/internal/agent"
	"mui/internal/shared"
	"strings"
	"testing"
	"time"
)

func TestServerOutboundDefaultAndNodeOverrides(t *testing.T) {
	p := newTestMui(t)
	serverID, auth := p.enroll("egress")
	p.newAgent(auth)
	var saved []shared.Node
	for i, mode := range []string{"inherit", "system", "interface"} {
		in := map[string]any{"serverId": serverID, "name": mode, "protocol": "ss", "method": "aes-256-gcm", "password": "a-test-password", "port": 52000 + i, "enabled": true, "direct": true, "outboundMode": mode}
		if mode == "interface" {
			in["outboundInterface"] = "eth0"
		}
		code, node, _ := p.do("POST", "/api/nodes", in, nil)
		if code != 201 {
			t.Fatalf("create: %d %v", code, node)
		}
		n, _ := p.store.Node(node["id"].(string))
		saved = append(saved, n)
	}
	// The explicit binding must block old Agent applies even when its report
	// falsely sets the capability. Upgrade jobs behind the apply still flow.
	code, out, _ := p.do("POST", "/agent/report", map[string]any{"agentVersion": "0.6.11", "nodeFirewallPolicies": true, "outboundBindingSupport": true}, auth)
	if code != 200 {
		t.Fatal(code, out)
	}
	if code, job, _ := p.do("GET", "/agent/job", nil, auth); code != 204 {
		t.Fatalf("old Agent got apply: %d %v", code, job)
	}
	srv, _ := p.store.Server(serverID)
	state := shared.DesiredState{Revision: srv.Revision, ProtocolVersion: 1}
	if err := p.store.PutOperation(shared.Operation{ID: ID(), ServerID: serverID, Kind: "agent.upgrade", Status: "queued", Revision: srv.Revision, CreatedAt: time.Now(), UpdatedAt: time.Now()}, state); err != nil {
		t.Fatal(err)
	}
	if code, job, _ := p.do("GET", "/agent/job", nil, auth); code != 200 || job["kind"] != "agent.upgrade" {
		t.Fatalf("upgrade blocked: %d %v", code, job)
	} else {
		if code, out, _ := p.do("POST", "/agent/report", map[string]any{"jobId": job["id"], "jobStatus": "success"}, auth); code != 200 {
			t.Fatal(code, out)
		}
	}
	code, out, _ = p.do("POST", "/agent/report", map[string]any{"agentVersion": "0.6.12", "outboundBindingSupport": true, "nodeFirewallPolicies": true, "multiUserStats": true}, auth)
	if code != 200 {
		t.Fatal(code, out)
	}
	p.applyAll(auth)
	srv, _ = p.store.Server(serverID)
	before := make([]string, len(saved))
	for i, n := range saved {
		before[i] = p.app.nodeFingerprint(srv, n, "a-test-password", "")
	}
	srv.OutboundInterface = "ppp0"
	code, out, _ = p.do("PATCH", "/api/servers/"+serverID, srv, nil)
	if code != 200 || out["outboundInterface"] != "ppp0" {
		t.Fatalf("default: %d %v", code, out)
	}
	srv, _ = p.store.Server(serverID)
	for i, n := range saved {
		changed := before[i] != p.app.nodeFingerprint(srv, n, "a-test-password", "")
		if changed != (i == 0) {
			t.Fatalf("override fingerprint %s changed=%t", n.OutboundMode, changed)
		}
		stored, _ := p.store.Node(n.ID)
		if (stored.Status == "pending") != (i == 0) {
			t.Fatalf("wrong node status %+v", stored)
		}
		live, err := p.app.nodeLive(stored, srv, "")
		if err != nil || live != (i != 0) {
			t.Fatalf("node readiness mode=%s live=%t err=%v", n.OutboundMode, live, err)
		}
	}
	desired, err := p.app.desired(serverID)
	if err != nil {
		t.Fatal(err)
	}
	if desired.OutboundInterface != "ppp0" {
		t.Fatal("default missing from desired state")
	}
	if err := agent.ValidateDesired(desired); err != nil {
		t.Fatal(err)
	}
	raw, err := shared.SingBoxConfig(desired.Nodes, "/certs", desired.OutboundInterface)
	if err != nil || !strings.Contains(string(raw), `"bind_interface": "ppp0"`) {
		t.Fatal(err, string(raw))
	}
	p.applyAll(auth)
	srv, _ = p.store.Server(serverID)
	live, err := p.app.nodeLive(saved[0], srv, "")
	if err != nil || !live {
		t.Fatalf("applied default not ready: %t %v", live, err)
	}
	// Metadata round-trips through the database; runtime capability cannot be
	// spoofed by an admin server edit.
	var decoded shared.Server
	blob, _ := json.Marshal(out)
	_ = json.Unmarshal(blob, &decoded)
	if decoded.OutboundInterface != "ppp0" {
		t.Fatal("field lost in API response")
	}
	srv.OutboundInterface = "bad/interface"
	if code, out, _ := p.do("PATCH", "/api/servers/"+serverID, srv, nil); code != 400 {
		t.Fatalf("invalid default: %d %v", code, out)
	}
	for _, n := range []map[string]any{{"outboundMode": "interface"}, {"outboundMode": "system", "outboundInterface": "ppp0"}, {"outboundMode": "interface", "outboundInterface": "bad/interface"}} {
		n["serverId"], n["name"], n["protocol"], n["method"], n["port"] = serverID, "bad", "ss", "aes-256-gcm", 53000
		if code, out, _ := p.do("POST", "/api/nodes", n, nil); code != 400 {
			t.Fatalf("invalid node: %d %v", code, out)
		}
	}
}

func TestServerOutboundCreation(t *testing.T) {
	p := newTestMui(t)
	input := map[string]any{"name": "egress", "country": "SG", "ipv4": "203.0.113.9", "roles": []string{"exit"}, "outboundInterface": "ppp0", "outboundBindingSupport": true}
	code, out, _ := p.do("POST", "/api/servers", input, nil)
	if code != 201 {
		t.Fatal(code, out)
	}
	srv := out["server"].(map[string]any)
	if srv["outboundInterface"] != "ppp0" || srv["outboundBindingSupport"] == true {
		t.Fatalf("admin fields: %v", srv)
	}
	input["outboundInterface"] = "ppp0;id"
	if code, out, _ := p.do("POST", "/api/servers", input, nil); code != 400 {
		t.Fatal(code, out)
	}
}

func TestNodeOutboundIPReportAndApply(t *testing.T) {
	p := newTestMui(t)
	id, auth := p.enroll("multi-ip")
	p.newAgent(auth)
	ips := []shared.InterfaceIP{
		{Interface: "eth0", IP: "192.0.2.15"}, {Interface: "eth0", IP: "192.0.2.89"},
		{Interface: "eth0", IP: "fe80::1"}, {Interface: "eth0", IP: "192.0.2.15"}, {Interface: "bad/name", IP: "192.0.2.16"},
	}
	report := func(version string, list []shared.InterfaceIP) shared.Server {
		t.Helper()
		code, out, _ := p.do("POST", "/agent/report", map[string]any{"agentVersion": version, "outboundIpSupport": true, "outboundIps": list, "multiUserStats": true, "nodeFirewallPolicies": true}, auth)
		if code != 200 {
			t.Fatal(code, out)
		}
		s, err := p.store.Server(id)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	n := map[string]any{"serverId": id, "name": "ip", "protocol": "ss", "method": "aes-256-gcm", "password": "test-password", "port": 50001, "enabled": true, "direct": true, "outboundMode": "ip", "outboundIp": ips[0].IP}
	if s := report("0.6.44", ips); s.OutboundIPSupport || len(s.OutboundIPs) > 0 {
		t.Fatal("accepted old agent")
	}
	if code, out, _ := p.do("POST", "/api/nodes", n, nil); code != 400 {
		t.Fatal(code, out)
	}
	s := report(shared.OutboundIPMinAgent, ips)
	if !s.OutboundIPSupport || len(s.OutboundIPs) != 2 || s.OutboundIPs[1] != ips[1] {
		t.Fatalf("unexpected list %+v", s.OutboundIPs)
	}
	n["outboundIp"] = "192.0.2.100"
	if code, out, _ := p.do("POST", "/api/nodes", n, nil); code != 400 {
		t.Fatal(code, out)
	}
	n["outboundIp"] = ips[0].IP
	code, out, _ := p.do("POST", "/api/nodes", n, nil)
	if code != 201 {
		t.Fatal(code, out)
	}
	nodeID := out["id"].(string)
	report("0.6.44", ips)
	if code, out, _ := p.do("GET", "/agent/job", nil, auth); code != 204 {
		t.Fatalf("old Agent received IP job: %d %v", code, out)
	}
	report(shared.OutboundIPMinAgent, ips)
	p.applyAll(auth)
	state, err := p.app.desired(id)
	if err != nil || len(state.Nodes) != 1 || state.Nodes[0].Node.OutboundIP != ips[0].IP {
		t.Fatal(err, state.Nodes)
	}
	n["outboundIp"] = ips[1].IP
	if code, out, _ := p.do("PATCH", "/api/nodes/"+nodeID, n, nil); code != 200 {
		t.Fatal(code, out)
	}
	updated, err := p.store.Node(nodeID)
	if err != nil || updated.OutboundIP != ips[1].IP || p.app.nodeFingerprint(s, updated, "", "") == p.app.nodeFingerprint(s, state.Nodes[0].Node, "", "") {
		t.Fatal("IP change not reflected in deployment")
	}
	p.applyAll(auth)
	report(shared.OutboundIPMinAgent, ips[:1])
	if code, out, _ := p.do("PATCH", "/api/nodes/"+nodeID, n, nil); code != 400 {
		t.Fatal(code, out)
	}
	n["enabled"] = false
	if code, out, _ := p.do("PATCH", "/api/nodes/"+nodeID, n, nil); code != 200 {
		t.Fatal(code, out)
	}
}

func TestOutboundIPMigrationAndCancel(t *testing.T) {
	p := newTestMui(t)
	source, auth := setupMigrateOnlineServer(t, p, "source", "192.0.2.10", "", func(s *shared.Server) {
		s.AgentVersion = shared.OutboundIPMinAgent
		s.OutboundIPSupport = true
		s.OutboundIPs = []shared.InterfaceIP{{Interface: "eth0", IP: "192.0.2.15"}}
	})
	target, targetAuth := setupMigrateOnlineServer(t, p, "target", "192.0.2.20", "", nil)
	id := createMigrateTestNode(t, p, map[string]any{"serverId": source, "name": "bound", "protocol": "ss", "port": 51001, "outboundMode": "ip", "outboundIp": "192.0.2.15"})
	p.applyAll(auth)
	path := "/api/nodes/" + id + "/migrate"
	if code, out, _ := p.do("POST", path, map[string]any{"targetServerId": target}, nil); code != 200 {
		t.Fatal(code, out)
	}
	moved, err := p.store.Node(id)
	if err != nil || moved.OutboundMode != "inherit" || moved.OutboundIP != "" {
		t.Fatal(err, moved)
	}
	old, err := p.app.desired(source)
	if err != nil || len(old.Nodes) != 1 || old.Nodes[0].Node.OutboundIP != "192.0.2.15" {
		t.Fatal("source binding lost during migration", err)
	}
	p.applyNext(targetAuth, "failed")
	if code, out, _ := p.do("POST", path+"/cancel", nil, nil); code != 200 {
		t.Fatal(code, out)
	}
	restored, err := p.store.Node(id)
	if err != nil || restored.OutboundMode != "ip" || restored.OutboundIP != "192.0.2.15" {
		t.Fatal(err, restored)
	}
}
