package server

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func setupMigrateOnlineServer(t *testing.T, p *testMui, name, ipv4, domain string, mutate func(*shared.Server)) (string, map[string]string) {
	t.Helper()
	code, out, _ := p.do("POST", "/api/servers", map[string]any{
		"name":    name,
		"roles":   []string{"exit"},
		"country": "SG",
		"ipv4":    ipv4,
		"domain":  domain,
	}, nil)
	if code != 201 {
		t.Fatalf("create server %s: %d %v", name, code, out)
	}
	id := out["server"].(map[string]any)["id"].(string)
	code, agentOut, _ := p.do("POST", "/agent/enroll", map[string]string{
		"serverId": id,
		"token":    out["enrollToken"].(string),
	}, nil)
	if code != 200 {
		t.Fatalf("enroll server %s: %d %v", name, code, agentOut)
	}
	headers := map[string]string{
		"X-Server-ID":   id,
		"Authorization": "Bearer " + agentOut["agentToken"].(string),
	}
	// Report modern capabilities so the server is online with sing-box and active UFW.
	report := map[string]any{
		"agentVersion":           "0.6.43",
		"coreBuild":              strings.Repeat("a", 64),
		"forwardTcpUdp":          true,
		"manualFirewallSupport":  true,
		"multiUserStats":         true,
		"nodeFirewallPolicies":   true,
		"nodeDomainBlock":        true,
		"nodeSocksOutbound":      true,
		"outboundBindingSupport": true,
		"agentProxySupport":      true,
		"forwardSupport":         true,
		"shadowTlsAuth":          true,
		"snellFixedPort":         true,
		"snellV6":                true,
		"ufwStatus":              "active",
		"sshPorts":               []int{22},
	}
	if code, rOut, _ := p.do("POST", "/agent/report", report, headers); code != 200 {
		t.Fatalf("report %s: %d %v", name, code, rOut)
	}
	if mutate != nil {
		srv, err := p.store.Server(id)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&srv)
		if err := p.store.PutServer(srv); err != nil {
			t.Fatal(err)
		}
	}
	return id, headers
}

func uploadTestCert(t *testing.T, p *testMui, domain string, days int) string {
	t.Helper()
	pemStr, keyStr := makeTestCertificate(t, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, days, domain)
	code, out, _ := p.do("POST", "/api/certificates", map[string]any{
		"name":   domain,
		"domain": domain,
		"pem":    pemStr,
		"key":    keyStr,
	}, nil)
	if code != 201 {
		t.Fatalf("create cert %s: %d %v", domain, code, out)
	}
	return out["id"].(string)
}

func createMigrateTestNode(t *testing.T, p *testMui, body map[string]any) string {
	t.Helper()
	code, out, _ := p.do("POST", "/api/nodes", body, nil)
	if code != 201 {
		t.Fatalf("create node: %d %v", code, out)
	}
	return out["id"].(string)
}

func latestQueuedOpRowID(t *testing.T, s *Store, serverID, kind string) int64 {
	t.Helper()
	rows, err := s.DB.Query(`SELECT rowid, data FROM mui_operations WHERE server_id=$1 ORDER BY rowid DESC`, serverID)
	if err != nil {
		t.Fatalf("query operations for %s: %v", serverID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var rowid int64
		var raw string
		if err := rows.Scan(&rowid, &raw); err != nil {
			t.Fatal(err)
		}
		var op shared.Operation
		if err := json.Unmarshal([]byte(raw), &op); err == nil && op.Status == "queued" && op.Kind == kind {
			return rowid
		}
	}
	return 0
}

func getPreview(t *testing.T, p *testMui, nodeID string, query url.Values) nodeMigratePreview {
	t.Helper()
	path := "/api/nodes/" + nodeID + "/migrate/preview"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	code, out, _ := p.do("GET", path, nil, nil)
	if code != 200 {
		t.Fatalf("preview %s: %d %v", path, code, out)
	}
	raw, _ := json.Marshal(out)
	var prev nodeMigratePreview
	if err := json.Unmarshal(raw, &prev); err != nil {
		t.Fatal(err)
	}
	return prev
}

func TestNodeMigratePreviewBlockersAndSuggestions(t *testing.T) {
	cases := []struct {
		name            string
		setup           func(t *testing.T, p *testMui) (nodeID string, query url.Values)
		wantCanMigrate  bool
		wantBlockerSub  string
		wantWarningSub  string
		checkSuggestion func(t *testing.T, prev nodeMigratePreview)
	}{
		{
			name: "same_server",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14001})
				return nID, url.Values{"targetServerId": {s1}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "不能是当前服务器",
		},
		{
			name: "external_target",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				code, extOut, _ := p.do("POST", "/api/servers", map[string]any{
					"name": "ext-b", "roles": []string{"exit"}, "country": "SG", "managementMode": "external", "firewallMode": "manual", "ipv4": "203.0.113.99",
				}, nil)
				if code != 201 {
					t.Fatalf("ext server: %d %v", code, extOut)
				}
				extID := extOut["server"].(map[string]any)["id"].(string)
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14002})
				return nID, url.Values{"targetServerId": {extID}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "外部管理",
		},
		{
			name: "external_source",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				code, extOut, _ := p.do("POST", "/api/servers", map[string]any{
					"name": "ext-a", "roles": []string{"exit"}, "country": "SG", "managementMode": "external", "firewallMode": "manual", "ipv4": "203.0.113.98",
				}, nil)
				if code != 201 {
					t.Fatalf("ext server: %d %v", code, extOut)
				}
				extID := extOut["server"].(map[string]any)["id"].(string)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": extID, "name": "ext-ss", "protocol": "ss", "method": "aes-256-gcm", "port": 14003, "password": "external-pass-1234",
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "外部管理",
		},
		{
			name: "target_offline",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					old := time.Now().Add(-5 * time.Minute)
					s.LastSeen = &old
				})
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14004})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "离线",
		},
		{
			name: "target_revoked",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.Status = "revoked"
				})
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14005})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "吊销",
		},
		{
			name: "target_entry_only_cannot_host_nodes",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-entry", "203.0.113.11", "", func(s *shared.Server) {
					s.Roles = []string{shared.RoleEntry}
				})
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14006})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "不支持承载节点",
		},
		{
			name: "target_missing_singbox",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.CoreBuild = ""
				})
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-1", "protocol": "ss", "port": 14007})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "sing-box",
		},
		{
			name: "port_conflict_suggests_free_port",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-move", "protocol": "ss", "port": 14008})
				_ = createMigrateTestNode(t, p, map[string]any{"serverId": s2, "name": "ss-occupant", "protocol": "ss", "port": 14008})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "14008",
			checkSuggestion: func(t *testing.T, prev nodeMigratePreview) {
				if prev.Suggested.PortReusable {
					t.Fatalf("expected PortReusable=false")
				}
				if prev.Suggested.Port == 14008 || prev.Suggested.Port < 10000 {
					t.Fatalf("expected free suggested port != 14008, got %d", prev.Suggested.Port)
				}
			},
		},
		{
			name: "port_conflict_resolved_with_override",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-move", "protocol": "ss", "port": 14009})
				_ = createMigrateTestNode(t, p, map[string]any{"serverId": s2, "name": "ss-occupant", "protocol": "ss", "port": 14009})
				return nID, url.Values{"targetServerId": {s2}, "port": {"51234"}}
			},
			wantCanMigrate: true,
			checkSuggestion: func(t *testing.T, prev nodeMigratePreview) {
				if prev.Suggested.Port != 51234 {
					t.Fatalf("expected suggested port 51234, got %d", prev.Suggested.Port)
				}
			},
		},
		{
			name: "ssh_port_conflict",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.SSHPorts = []int{22, 14010}
				})
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-ssh", "protocol": "ss", "port": 14010})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "SSH 端口",
			checkSuggestion: func(t *testing.T, prev nodeMigratePreview) {
				if prev.Suggested.Port == 14010 {
					t.Fatalf("expected suggested port != SSH port 14010")
				}
			},
		},
		{
			name: "forward_port_conflict",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-fwd", "protocol": "ss", "port": 14011})
				code, fOut, _ := p.do("POST", "/api/forwards", map[string]any{
					"serverId": s2, "name": "manual-fwd", "network": "tcp+udp", "listen": "::", "port": 14011,
					"targets": []map[string]any{{"host": "198.51.100.1", "port": 443}}, "enabled": true,
				}, nil)
				if code != 201 {
					t.Fatalf("create forward: %d %v", code, fOut)
				}
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "转发规则",
		},
		{
			name: "anytls_cert_does_not_cover_target",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "a.example.test", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "b.example.test", nil)
				certA := uploadTestCert(t, p, "a.example.test", 60)
				_ = uploadTestCert(t, p, "b.example.test", 60)
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": s1, "name": "anytls-1", "protocol": "anytls", "port": 14012,
					"certificateId": certA, "tlsName": "a.example.test",
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "证书",
			checkSuggestion: func(t *testing.T, prev nodeMigratePreview) {
				if prev.Suggested.CertificateID == "" || prev.Suggested.TLSName != "b.example.test" {
					t.Fatalf("expected suggested cert for b.example.test, got cert=%q tls=%q", prev.Suggested.CertificateID, prev.Suggested.TLSName)
				}
			},
		},
		{
			name: "socks5_target_ufw_inactive",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.UFWStatus = "inactive"
				})
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": s1, "name": "socks-1", "protocol": "socks5", "port": 14013,
					"username": "muiuser", "password": "strong-password-123",
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "UFW",
		},
		{
			name: "agent_lacks_snell_v6_capability",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.SnellV6 = false
				})
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": s1, "name": "snell-v6", "protocol": "snell", "snellVersion": 6,
					"port": 14014, "snellPort": 24014, "shadowTlsHost": "www.apple.com",
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "Snell v6",
		},
		{
			name: "agent_lacks_domain_block_capability",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", func(s *shared.Server) {
					s.NodeDomainBlock = false
				})
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": s1, "name": "ss-block", "protocol": "ss", "port": 14015,
					"blockedDomains": []string{"ads.example.com"},
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: false,
			wantBlockerSub: "域名拦截",
		},
		{
			name: "outbound_interface_resets_with_warning",
			setup: func(t *testing.T, p *testMui) (string, url.Values) {
				s1, _ := setupMigrateOnlineServer(t, p, "srv-a", "203.0.113.10", "", nil)
				s2, _ := setupMigrateOnlineServer(t, p, "srv-b", "203.0.113.11", "", nil)
				nID := createMigrateTestNode(t, p, map[string]any{
					"serverId": s1, "name": "ss-iface", "protocol": "ss", "port": 14016,
					"listen": "203.0.113.10", "publishAddress": "old.example.test",
					"outboundMode": "interface", "outboundInterface": "eth1",
				})
				return nID, url.Values{"targetServerId": {s2}}
			},
			wantCanMigrate: true,
			wantWarningSub: "出口绑定",
			checkSuggestion: func(t *testing.T, prev nodeMigratePreview) {
				if prev.Suggested.Listen != "0.0.0.0" || prev.Suggested.PublishAddress != "" || prev.Suggested.OutboundMode != "inherit" || prev.Suggested.OutboundInterface != "" {
					t.Fatalf("unexpected field resets: %+v", prev.Suggested)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestMui(t)
			nodeID, query := tc.setup(t, p)
			prev := getPreview(t, p, nodeID, query)
			if prev.CanMigrate != tc.wantCanMigrate {
				t.Fatalf("CanMigrate=%v want %v (blockers=%v warnings=%v)", prev.CanMigrate, tc.wantCanMigrate, prev.Blockers, prev.Warnings)
			}
			if tc.wantBlockerSub != "" {
				joined := strings.Join(prev.Blockers, " | ")
				if !strings.Contains(joined, tc.wantBlockerSub) {
					t.Fatalf("blockers %q missing %q", joined, tc.wantBlockerSub)
				}
			}
			if tc.wantWarningSub != "" {
				joined := strings.Join(prev.Warnings, " | ")
				if !strings.Contains(joined, tc.wantWarningSub) {
					t.Fatalf("warnings %q missing %q", joined, tc.wantWarningSub)
				}
			}
			if tc.checkSuggestion != nil {
				tc.checkSuggestion(t, prev)
			}
		})
	}
}

func TestNodeMigrateExecutionDualServingAndTeardown(t *testing.T) {
	p := newTestMui(t)
	s1, agent1 := setupMigrateOnlineServer(t, p, "old-exit", "203.0.113.10", "", nil)
	s2, agent2 := setupMigrateOnlineServer(t, p, "new-exit", "203.0.113.20", "", nil)

	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": s1, "name": "ss-alpha", "protocol": "ss", "port": 15001, "direct": true,
	})
	p.applyAll(agent1)

	secretBefore, err := p.store.NodeSecret(nID)
	if err != nil {
		t.Fatal(err)
	}

	// Execute migration with a new port on target server.
	code, out, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": s2,
		"port":           15002,
	}, nil)
	if code != 200 {
		t.Fatalf("migrate: %d %v", code, out)
	}

	// Verify DB state immediately after migration starts.
	migrated, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	if migrated.ServerID != s2 || migrated.Port != 15002 || migrated.MigratingFromServerID != s1 || migrated.PreviousServerID != s1 || migrated.MigratedAt == nil || migrated.Status != "pending" {
		t.Fatalf("unexpected migrating node state: %+v", migrated)
	}
	secretAfter, err := p.store.NodeSecret(nID)
	if err != nil || secretAfter != secretBefore {
		t.Fatalf("secret changed across migration: before=%q after=%q err=%v", secretBefore, secretAfter, err)
	}

	// Node list under old server must NOT show the migrating node; new server MUST show it.
	code, oldList, _ := p.do("GET", "/api/nodes?serverId="+s1+"&limit=50", nil, nil)
	if code != 200 || len(oldList["items"].([]any)) != 0 {
		t.Fatalf("expected 0 nodes listed under old server, got %d %v", code, oldList)
	}
	code, newList, _ := p.do("GET", "/api/nodes?serverId="+s2+"&limit=50", nil, nil)
	if code != 200 || len(newList["items"].([]any)) != 1 {
		t.Fatalf("expected 1 node listed under new server, got %d %v", code, newList)
	}

	// Creating another node on old server with the old port (15001) must fail during dual-serving!
	code, conflictOut, _ := p.do("POST", "/api/nodes", map[string]any{
		"serverId": s1, "name": "ss-collide", "protocol": "ss", "port": 15001,
	}, nil)
	if code != 409 {
		t.Fatalf("expected 409 port conflict on old server during dual-serving, got %d %v", code, conflictOut)
	}

	// Editing or deleting the node while migrating must be rejected with 409.
	if code, _, _ := p.do("DELETE", "/api/nodes/"+nID, nil, nil); code != 409 {
		t.Fatalf("expected 409 deleting migrating node, got %d", code)
	}

	// Desired state for OLD server STILL contains the node with its OLD port (15001) and strips migration metadata.
	oldDesired, err := p.app.desired(s1)
	if err != nil {
		t.Fatal(err)
	}
	if len(oldDesired.Nodes) != 1 || oldDesired.Nodes[0].Node.ID != nID || oldDesired.Nodes[0].Node.Port != 15001 {
		t.Fatalf("old server desired state should dual-serve old port 15001, got %+v", oldDesired.Nodes)
	}
	if oldDesired.Nodes[0].Node.MigratingFromServerID != "" || oldDesired.Nodes[0].Node.PreviousServerID != "" || oldDesired.Nodes[0].Node.MigratedAt != nil || oldDesired.Nodes[0].Node.MigrationSnapshot != nil {
		t.Fatalf("panel-only migration fields leaked into signed desired state: %+v", oldDesired.Nodes[0].Node)
	}

	// Desired state for NEW server contains the node with its NEW port (15002).
	newDesired, err := p.app.desired(s2)
	if err != nil {
		t.Fatal(err)
	}
	if len(newDesired.Nodes) != 1 || newDesired.Nodes[0].Node.ID != nID || newDesired.Nodes[0].Node.Port != 15002 {
		t.Fatalf("new server desired state should serve new port 15002, got %+v", newDesired.Nodes)
	}

	// Target server applies cleanly -> completes migration and queues teardown on old server!
	p.applyAll(agent2)

	done, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "active" || done.MigratingFromServerID != "" || done.MigrationSnapshot != nil {
		t.Fatalf("expected active node with cleared migrating fields, got %+v", done)
	}
	if done.PreviousServerID != s1 || done.MigratedAt == nil {
		t.Fatalf("expected PreviousServerID and MigratedAt preserved for 24h traffic grace, got %+v", done)
	}

	// Old server's desired state now has ZERO nodes, and a teardown nodes.apply job is queued for it.
	oldDesiredAfter, err := p.app.desired(s1)
	if err != nil {
		t.Fatal(err)
	}
	if len(oldDesiredAfter.Nodes) != 0 {
		t.Fatalf("expected old server desired state to drop node after completion, got %+v", oldDesiredAfter.Nodes)
	}
	code, job, _ := p.do("GET", "/agent/job", nil, agent1)
	if code != 200 || job["kind"] != "nodes.apply" {
		t.Fatalf("expected queued nodes.apply teardown job on old server, got %d %v", code, job)
	}
	if code, _, _ := p.do("POST", "/agent/report", map[string]any{"jobId": job["id"], "jobStatus": "success"}, agent1); code != 200 {
		t.Fatalf("old server teardown report failed: %d", code)
	}

	// Audit log contains node.migrate entry.
	var auditCount int
	if err := p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='node.migrate' AND target=$1`, nID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 node.migrate audit entry for %s, got count=%d err=%v", nID, auditCount, err)
	}
}

func TestNodeMigrateRoutesAndSubscriptionFollow(t *testing.T) {
	p := newTestMui(t)
	entryID, entryAgent := setupMigrateOnlineServer(t, p, "entry-1", "203.0.113.1", "", func(s *shared.Server) {
		s.Roles = []string{shared.RoleEntry}
		s.InternalAddress = "10.10.0.1"
		s.Provider = "acme"
		s.Region = "sg"
	})
	exit1, agent1 := setupMigrateOnlineServer(t, p, "exit-1", "203.0.113.10", "", func(s *shared.Server) {
		s.InternalAddress = "10.10.0.2"
		s.Provider = "acme"
		s.Region = "sg"
	})
	exit2, agent2 := setupMigrateOnlineServer(t, p, "exit-2", "203.0.113.20", "", func(s *shared.Server) {
		// Different provider/subnet -> NodeInternal must be reset to false!
		s.InternalAddress = "10.99.0.2"
		s.Provider = "other"
		s.Region = "jp"
	})

	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": exit1, "name": "ss-exit", "protocol": "ss", "port": 15100, "direct": true,
		"firewallPolicy": "all",
	})
	// Route ending at nID using NodeInternal=true.
	code, rtOut, _ := p.do("POST", "/api/routes", map[string]any{
		"name":          "route-sg",
		"entryServerId": entryID,
		"nodeId":        nID,
		"port":          16100,
		"nodeInternal":  true,
		"enabled":       true,
	}, nil)
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rtOut)
	}
	routeID := rtOut["id"].(string)

	// Subscription using nID directly.
	code, subOut, _ := p.do("POST", "/api/subscriptions", map[string]any{
		"name":    "sub-main",
		"format":  "surge",
		"nodeIds": []string{nID},
		"enabled": true,
	}, nil)
	if code != 201 {
		t.Fatalf("create sub: %d %v", code, subOut)
	}
	subID := subOut["id"].(string)
	p.applyAll(agent1)
	p.applyAll(entryAgent)

	// Preview should show route & subscription impact plus NodeInternal warning.
	prev := getPreview(t, p, nID, url.Values{"targetServerId": {exit2}})
	if !prev.CanMigrate {
		t.Fatalf("expected canMigrate=true, blockers=%v", prev.Blockers)
	}
	if len(prev.Impact.Routes) != 1 || prev.Impact.Routes[0] != "route-sg" {
		t.Fatalf("expected route impact [route-sg], got %v", prev.Impact.Routes)
	}
	if len(prev.Impact.Subscriptions) != 1 || prev.Impact.Subscriptions[0] != "sub-main" {
		t.Fatalf("expected sub impact [sub-main], got %v", prev.Impact.Subscriptions)
	}
	if !strings.Contains(strings.Join(prev.Warnings, " | "), "内网") {
		t.Fatalf("expected NodeInternal warning, got %v", prev.Warnings)
	}

	// Execute migration to exit2 with new port 15101.
	code, mOut, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": exit2,
		"port":           15101,
	}, nil)
	if code != 200 {
		t.Fatalf("migrate: %d %v", code, mOut)
	}

	// Route NodeInternal is cleared for target, BUT while exit2 has not finished
	// nodes.apply yet, the entry forward MUST keep pointing at exit1's old
	// internal address and old port (10.10.0.2:15100) with zero forward jobs queued.
	routesAfter, err := p.store.Routes()
	if err != nil {
		t.Fatal(err)
	}
	var rtAfter shared.Route
	for _, rt := range routesAfter {
		if rt.ID == routeID {
			rtAfter = rt
			break
		}
	}
	if rtAfter.ID == "" || rtAfter.NodeInternal {
		t.Fatalf("expected route NodeInternal reset to false, got %+v", rtAfter)
	}
	entryForwardsDuring, err := p.store.Forwards(entryID)
	if err != nil || len(entryForwardsDuring) == 0 {
		t.Fatalf("entry forwards during migration: %v %+v", err, entryForwardsDuring)
	}
	foundOldTarget := false
	for _, f := range entryForwardsDuring {
		if f.RouteID == routeID {
			if len(f.Targets) != 1 || f.Targets[0].Host != "10.10.0.2" || f.Targets[0].Port != 15100 {
				t.Fatalf("during migration route forward must stay on old internal target 10.10.0.2:15100, got %+v", f.Targets)
			}
			foundOldTarget = true
		}
	}
	if !foundOldTarget {
		t.Fatalf("missing route forward during migration: %+v", entryForwardsDuring)
	}
	if jobCode, jobOut, _ := p.do("GET", "/agent/job", nil, entryAgent); jobCode != 204 {
		t.Fatalf("expected no forwards.apply on entry before target completes, got %d %v", jobCode, jobOut)
	}

	// RouteSources on BOTH servers must allow entry-1 during migration:
	// - new server (exit2) pre-allows entry's public IPv4 (203.0.113.1)
	// - old dual-serving server (exit1) keeps allowing entry's internal IP (10.10.0.1)
	nodeAfter, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nodeAfter.RouteSources, "203.0.113.1") {
		t.Fatalf("expected new server RouteSources to include entry public IP 203.0.113.1, got %q", nodeAfter.RouteSources)
	}
	oldDesiredDuring, err := p.app.desired(exit1)
	if err != nil {
		t.Fatal(err)
	}
	if len(oldDesiredDuring.Nodes) != 1 || !strings.Contains(oldDesiredDuring.Nodes[0].Node.RouteSources, "10.10.0.1") {
		t.Fatalf("expected old dual-serving server RouteSources to keep internal IP 10.10.0.1, got %+v", oldDesiredDuring.Nodes)
	}

	// Apply on exit2 -> completes migration, cuts route over to exit2 FIRST,
	// then queues teardown on exit1.
	p.applyAll(agent2)

	entryForwardsAfter, err := p.store.Forwards(entryID)
	if err != nil || len(entryForwardsAfter) == 0 {
		t.Fatalf("entry forwards after completion: %v %+v", err, entryForwardsAfter)
	}
	foundNewTarget := false
	for _, f := range entryForwardsAfter {
		if f.RouteID == routeID && len(f.Targets) == 1 && f.Targets[0].Host == "203.0.113.20" && f.Targets[0].Port == 15101 {
			foundNewTarget = true
		}
	}
	if !foundNewTarget {
		t.Fatalf("expected route forward target switched to 203.0.113.20:15101 after target active, got %+v", entryForwardsAfter)
	}

	// Verify operation ordering: entry forwards.apply was queued BEFORE exit1 teardown nodes.apply.
	entryFwdRowID := latestQueuedOpRowID(t, p.store, entryID, "forwards.apply")
	oldTeardownRowID := latestQueuedOpRowID(t, p.store, exit1, "nodes.apply")
	if entryFwdRowID <= 0 || oldTeardownRowID <= 0 || entryFwdRowID >= oldTeardownRowID {
		t.Fatalf("expected entry forwards.apply (rowid=%d) queued strictly before old teardown nodes.apply (rowid=%d)", entryFwdRowID, oldTeardownRowID)
	}

	p.applyAll(entryAgent)
	p.applyAll(agent1)

	// Subscription NodeIDs unchanged, and downloaded Clash config uses new server IP & port.
	subsAfter, err := p.store.Subscriptions()
	if err != nil {
		t.Fatal(err)
	}
	var subAfter shared.Subscription
	for _, s := range subsAfter {
		if s.ID == subID {
			subAfter = s
			break
		}
	}
	if subAfter.ID == "" || len(subAfter.NodeIDs) != 1 || subAfter.NodeIDs[0] != nID {
		t.Fatalf("expected subscription nodeIds unchanged [%s], got %v", nID, subAfter.NodeIDs)
	}
	code, linkOut, _ := p.do("GET", "/api/subscriptions/"+subID+"/link", nil, nil)
	if code != 200 {
		t.Fatalf("sub link: %d %v", code, linkOut)
	}
	linkStr := linkOut["url"].(string)
	u, err := url.Parse(linkStr)
	if err != nil {
		t.Fatal(err)
	}
	subCode, subBody := p.fetch(u.Path)
	if subCode != 200 {
		t.Fatalf("fetch subscription %s: %d %s", u.Path, subCode, subBody)
	}
	if !strings.Contains(subBody, "203.0.113.20") || !strings.Contains(subBody, "15101") {
		t.Fatalf("expected subscription output to use new server 203.0.113.20:15101, got:\n%s", subBody)
	}
	if strings.Contains(subBody, "203.0.113.10") {
		t.Fatalf("subscription output still contains old server IP 203.0.113.10:\n%s", subBody)
	}
}

func TestNodeMigrateTrafficGracePeriodAndDedup(t *testing.T) {
	p := newTestMui(t)
	s1, agent1 := setupMigrateOnlineServer(t, p, "old-t", "203.0.113.10", "", nil)
	s2, agent2 := setupMigrateOnlineServer(t, p, "new-t", "203.0.113.20", "", nil)
	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": s1, "name": "ss-traffic", "protocol": "ss", "port": 15200, "direct": true,
	})
	code, subOut, _ := p.do("POST", "/api/subscriptions", map[string]any{
		"name": "sub-traffic", "format": "surge", "nodeIds": []string{nID}, "enabled": true,
	}, nil)
	if code != 201 {
		t.Fatalf("create sub: %d %v", code, subOut)
	}
	subID := subOut["id"].(string)
	p.applyAll(agent1)

	// Migrate and complete on new server.
	code, out, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{"targetServerId": s2}, nil)
	if code != 200 {
		t.Fatalf("migrate: %d %v", code, out)
	}
	p.applyAll(agent2)

	now := time.Now().UTC()

	// 1) Within 24h grace period: old server's final traffic report is accepted.
	if err := p.store.SaveTraffic(s1, []shared.TrafficPoint{
		{NodeID: nID, InstanceID: "old-inst", Sequence: 1, At: now, Uplink: 1000, Downlink: 2000},
	}); err != nil {
		t.Fatalf("SaveTraffic old within 24h: %v", err)
	}
	// Duplicate (node_id, instance_id, sequence) from old server must NOT double count.
	if err := p.store.SaveTraffic(s1, []shared.TrafficPoint{
		{NodeID: nID, InstanceID: "old-inst", Sequence: 1, At: now, Uplink: 1000, Downlink: 2000},
	}); err != nil {
		t.Fatalf("SaveTraffic duplicate: %v", err)
	}
	// User traffic from old server within 24h also accepted and deduplicated.
	if err := p.store.SaveUserTraffic(s1, []shared.UserTrafficPoint{
		{NodeID: nID, SubscriptionID: subID, InstanceID: "old-inst", Sequence: 1, At: now, Uplink: 400, Downlink: 600},
		{NodeID: nID, SubscriptionID: subID, InstanceID: "old-inst", Sequence: 1, At: now, Uplink: 400, Downlink: 600},
	}); err != nil {
		t.Fatalf("SaveUserTraffic old within 24h: %v", err)
	}

	// 2) New server traffic report is accepted alongside old server's.
	if err := p.store.SaveTraffic(s2, []shared.TrafficPoint{
		{NodeID: nID, InstanceID: "new-inst", Sequence: 1, At: now, Uplink: 500, Downlink: 700},
	}); err != nil {
		t.Fatalf("SaveTraffic new: %v", err)
	}

	totals, err := p.store.NodeTotals()
	if err != nil {
		t.Fatal(err)
	}
	if totals[nID][0] != 1500 || totals[nID][1] != 2700 {
		t.Fatalf("expected totals [1500 2700], got %v", totals[nID])
	}

	// 3) After 24h grace period expires, old server's report must be ignored!
	node, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().Add(-25 * time.Hour)
	node.MigratedAt = &expiredAt
	if err := p.store.UpdateNodeData(node); err != nil {
		t.Fatal(err)
	}
	if err := p.store.SaveTraffic(s1, []shared.TrafficPoint{
		{NodeID: nID, InstanceID: "old-inst", Sequence: 2, At: now, Uplink: 9999, Downlink: 9999},
	}); err != nil {
		t.Fatalf("SaveTraffic old after 24h: %v", err)
	}
	if err := p.store.SaveUserTraffic(s1, []shared.UserTrafficPoint{
		{NodeID: nID, SubscriptionID: subID, InstanceID: "old-inst", Sequence: 2, At: now, Uplink: 8888, Downlink: 8888},
	}); err != nil {
		t.Fatalf("SaveUserTraffic old after 24h: %v", err)
	}

	totalsAfter, err := p.store.NodeTotals()
	if err != nil {
		t.Fatal(err)
	}
	if totalsAfter[nID][0] != 1500 || totalsAfter[nID][1] != 2700 {
		t.Fatalf("expired grace traffic from old server should be rejected; got %v", totalsAfter[nID])
	}
	var userUp, userDown int64
	if err := p.store.DB.QueryRow(`SELECT uplink, downlink FROM mui_user_totals WHERE node_id=$1 AND subscription_id=$2`, nID, subID).Scan(&userUp, &userDown); err != nil {
		t.Fatal(err)
	}
	if userUp != 400 || userDown != 600 {
		t.Fatalf("expected user totals [400 600], got [%d %d]", userUp, userDown)
	}
}

func TestNodeMigrateCancelRollback(t *testing.T) {
	p := newTestMui(t)
	entryID, entryAgent := setupMigrateOnlineServer(t, p, "entry-c", "203.0.113.1", "", func(s *shared.Server) {
		s.Roles = []string{shared.RoleEntry}
		s.InternalAddress = "10.20.0.1"
	})
	s1, agent1 := setupMigrateOnlineServer(t, p, "old-c", "203.0.113.10", "", func(s *shared.Server) {
		s.InternalAddress = "10.20.0.2"
	})
	s2, agent2 := setupMigrateOnlineServer(t, p, "new-c", "203.0.113.20", "", nil)

	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": s1, "name": "ss-cancel", "protocol": "ss", "port": 15300,
		"listen": "203.0.113.10", "publishAddress": "old.cancel.test",
		"outboundMode": "interface", "outboundInterface": "eth2",
	})
	code, rtOut, _ := p.do("POST", "/api/routes", map[string]any{
		"name": "rt-cancel", "entryServerId": entryID, "nodeId": nID, "port": 16300, "nodeInternal": true, "enabled": true,
	}, nil)
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rtOut)
	}
	routeID := rtOut["id"].(string)
	p.applyAll(agent1)
	p.applyAll(entryAgent)

	// Start migration to s2 with a new port.
	code, mOut, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": s2, "port": 15301,
	}, nil)
	if code != 200 {
		t.Fatalf("migrate: %d %v", code, mOut)
	}

	// Simulate target server apply failure -> node enters error while keeping MigratingFromServerID.
	p.applyNext(agent2, "failed")
	failedNode, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	if failedNode.Status != "error" || failedNode.MigratingFromServerID != s1 {
		t.Fatalf("expected error node still migrating from %s, got %+v", s1, failedNode)
	}
	// While failed on target, route forward must still target old server 10.20.0.2:15300.
	entryForwardsFailed, err := p.store.Forwards(entryID)
	if err != nil || len(entryForwardsFailed) == 0 {
		t.Fatalf("entry forwards on failure: %v %+v", err, entryForwardsFailed)
	}
	for _, f := range entryForwardsFailed {
		if f.RouteID == routeID && (len(f.Targets) != 1 || f.Targets[0].Host != "10.20.0.2" || f.Targets[0].Port != 15300) {
			t.Fatalf("route forward drifted on target failure: %+v", f.Targets)
		}
	}

	// Cancel migration -> restores old ServerID, Port, Listen, PublishAddress, OutboundInterface, and Route NodeInternal.
	code, cOut, _ := p.do("POST", "/api/nodes/"+nID+"/migrate/cancel", nil, nil)
	if code != 200 {
		t.Fatalf("cancel: %d %v", code, cOut)
	}
	// Because the route stayed pointed at s1 throughout migration, cancelling must
	// NOT change entry forwards or queue any forwards.apply on entryID.
	if jobCode, jobOut, _ := p.do("GET", "/agent/job", nil, entryAgent); jobCode != 204 {
		t.Fatalf("expected zero forwards.apply on entry after cancel, got %d %v", jobCode, jobOut)
	}
	entryForwardsAfterCancel, err := p.store.Forwards(entryID)
	if err != nil || len(entryForwardsAfterCancel) == 0 {
		t.Fatalf("entry forwards after cancel: %v %+v", err, entryForwardsAfterCancel)
	}
	for _, f := range entryForwardsAfterCancel {
		if f.RouteID == routeID && (len(f.Targets) != 1 || f.Targets[0].Host != "10.20.0.2" || f.Targets[0].Port != 15300) {
			t.Fatalf("route forward changed unexpectedly after cancel: %+v", f.Targets)
		}
	}
	restored, err := p.store.Node(nID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.ServerID != s1 || restored.Port != 15300 || restored.Listen != "203.0.113.10" ||
		restored.PublishAddress != "old.cancel.test" || restored.OutboundMode != "interface" || restored.OutboundInterface != "eth2" ||
		restored.MigratingFromServerID != "" || restored.PreviousServerID != "" || restored.MigratedAt != nil {
		t.Fatalf("unexpected restored node: %+v", restored)
	}
	routesRestored, err := p.store.Routes()
	if err != nil {
		t.Fatal(err)
	}
	var rtRestored shared.Route
	for _, rt := range routesRestored {
		if rt.ID == routeID {
			rtRestored = rt
			break
		}
	}
	if !rtRestored.NodeInternal {
		t.Fatalf("expected route NodeInternal restored to true on cancel")
	}

	// Target server desired state no longer has the node; old server desired state has it on port 15300.
	targetDesired, _ := p.app.desired(s2)
	if len(targetDesired.Nodes) != 0 {
		t.Fatalf("expected target desired empty after cancel, got %+v", targetDesired.Nodes)
	}
	oldDesired, _ := p.app.desired(s1)
	if len(oldDesired.Nodes) != 1 || oldDesired.Nodes[0].Node.Port != 15300 {
		t.Fatalf("expected old desired to have node on port 15300, got %+v", oldDesired.Nodes)
	}

	// Both servers have apply jobs queued and can succeed cleanly.
	p.applyAll(agent2)
	p.applyAll(agent1)

	// Cancelling again when not migrating returns 409.
	if code, _, _ := p.do("POST", "/api/nodes/"+nID+"/migrate/cancel", nil, nil); code != 409 {
		t.Fatalf("expected 409 cancelling non-migrating node, got %d", code)
	}
}

func TestNodeMigrateOldServerOfflineAndDeleted(t *testing.T) {
	t.Run("old_server_offline", func(t *testing.T) {
		p := newTestMui(t)
		s1, agent1 := setupMigrateOnlineServer(t, p, "old-off", "203.0.113.10", "", nil)
		s2, agent2 := setupMigrateOnlineServer(t, p, "new-on", "203.0.113.20", "", nil)
		nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-off", "protocol": "ss", "port": 15400})
		p.applyAll(agent1)

		// Take old server offline before migrating.
		srv1, _ := p.store.Server(s1)
		oldTime := time.Now().Add(-10 * time.Minute)
		srv1.LastSeen = &oldTime
		_ = p.store.PutServer(srv1)

		code, out, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{"targetServerId": s2}, nil)
		if code != 200 {
			t.Fatalf("migrate from offline source should succeed: %d %v", code, out)
		}
		p.applyAll(agent2)

		done, _ := p.store.Node(nID)
		if done.Status != "active" || done.MigratingFromServerID != "" {
			t.Fatalf("expected migration complete despite offline old server, got %+v", done)
		}
		// Teardown job should be waiting in queue for old server when it returns online.
		code, job, _ := p.do("GET", "/agent/job", nil, agent1)
		if code != 200 || job["kind"] != "nodes.apply" {
			t.Fatalf("expected queued teardown job for offline old server, got %d %v", code, job)
		}
	})

	t.Run("old_server_deleted_during_migration", func(t *testing.T) {
		p := newTestMui(t)
		s1, agent1 := setupMigrateOnlineServer(t, p, "old-del", "203.0.113.10", "", nil)
		s2, agent2 := setupMigrateOnlineServer(t, p, "new-del", "203.0.113.20", "", nil)
		nID := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "ss-del", "protocol": "ss", "port": 15401})
		p.applyAll(agent1)

		code, out, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{"targetServerId": s2}, nil)
		if code != 200 {
			t.Fatalf("migrate: %d %v", code, out)
		}

		// Revoke and delete old server while migration is still pending on target.
		srv1, _ := p.store.Server(s1)
		srv1.Status = "revoked"
		oldTime := time.Now().Add(-10 * time.Minute)
		srv1.LastSeen = &oldTime
		_ = p.store.PutServer(srv1)
		if code, dOut, _ := p.do("DELETE", "/api/servers/"+s1+"?force=1", nil, nil); code != 200 {
			t.Fatalf("delete old server: %d %v", code, dOut)
		}

		// Target server completes apply -> must complete cleanly and skip teardown without error.
		p.applyAll(agent2)
		done, err := p.store.Node(nID)
		if err != nil {
			t.Fatal(err)
		}
		if done.Status != "active" || done.MigratingFromServerID != "" {
			t.Fatalf("expected clean completion after old server deletion, got %+v", done)
		}
	})
}

func TestServerBatchMigrateAllOrNothingAndSuccess(t *testing.T) {
	p := newTestMui(t)
	s1, agent1 := setupMigrateOnlineServer(t, p, "batch-src", "203.0.113.10", "", func(s *shared.Server) {
		s.Roles = []string{shared.RoleEntry, shared.RoleExit}
	})
	s2, agent2 := setupMigrateOnlineServer(t, p, "batch-dst", "203.0.113.20", "", nil)
	otherExit, _ := setupMigrateOnlineServer(t, p, "other-exit", "203.0.113.30", "", nil)

	n1 := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "n-one", "protocol": "ss", "port": 15501})
	n2 := createMigrateTestNode(t, p, map[string]any{"serverId": s1, "name": "n-two", "protocol": "ss", "port": 15502})
	// Occupy port 15502 on target server so n2 has a blocker unless overridden.
	_ = createMigrateTestNode(t, p, map[string]any{"serverId": s2, "name": "dst-busy", "protocol": "ss", "port": 15502})
	// Add a manual forward and a route where s1 is the entry server to verify batch warnings.
	if code, out, _ := p.do("POST", "/api/forwards", map[string]any{
		"serverId": s1, "name": "src-fwd", "network": "tcp", "listen": "::", "port": 18080,
		"targets": []map[string]any{{"host": "198.51.100.1", "port": 80}}, "enabled": true,
	}, nil); code != 201 {
		t.Fatalf("create forward: %d %v", code, out)
	}
	otherNode := createMigrateTestNode(t, p, map[string]any{"serverId": otherExit, "name": "other-n", "protocol": "ss", "port": 15599})
	if code, out, _ := p.do("POST", "/api/routes", map[string]any{
		"name": "src-entry-route", "entryServerId": s1, "nodeId": otherNode, "port": 18081, "enabled": true,
	}, nil); code != 201 {
		t.Fatalf("create route: %d %v", code, out)
	}
	p.applyAll(agent1)
	p.applyAll(agent2)

	// 1) Batch preview reports warnings (manual forward + entry route) and canMigrate=false due to n2 port conflict.
	code, prevOut, _ := p.do("GET", "/api/servers/"+s1+"/nodes/migrate/preview?targetServerId="+s2, nil, nil)
	if code != 200 {
		t.Fatalf("batch preview: %d %v", code, prevOut)
	}
	rawPrev, _ := json.Marshal(prevOut)
	var batchPrev serverBatchMigratePreview
	if err := json.Unmarshal(rawPrev, &batchPrev); err != nil {
		t.Fatal(err)
	}
	if batchPrev.CanMigrate {
		t.Fatalf("expected batch canMigrate=false while n2 has port conflict")
	}
	warnText := strings.Join(batchPrev.Warnings, " | ")
	if !strings.Contains(warnText, "手动转发") || !strings.Contains(warnText, "入口") {
		t.Fatalf("expected manual forward and entry route warnings, got %v", batchPrev.Warnings)
	}

	// 2) Attempting batch migrate without resolving n2's port conflict must fail atomically (409, ZERO nodes moved!).
	code, failOut, _ := p.do("POST", "/api/servers/"+s1+"/nodes/migrate", map[string]any{
		"targetServerId": s2,
	}, nil)
	if code != 409 {
		t.Fatalf("expected 409 when 1 of 2 nodes has blocker, got %d %v", code, failOut)
	}
	checkN1, _ := p.store.Node(n1)
	checkN2, _ := p.store.Node(n2)
	if checkN1.ServerID != s1 || checkN2.ServerID != s1 || checkN1.MigratingFromServerID != "" || checkN2.MigratingFromServerID != "" {
		t.Fatalf("atomic batch failure should move ZERO nodes, got n1=%+v n2=%+v", checkN1, checkN2)
	}

	// 3) Supply override port for n2 -> batch preview passes and batch migrate succeeds for both nodes!
	overridesJSON, _ := json.Marshal(map[string]any{n2: map[string]any{"port": 52502}})
	code, prev2Out, _ := p.do("GET", fmt.Sprintf("/api/servers/%s/nodes/migrate/preview?targetServerId=%s&overrides=%s", s1, s2, url.QueryEscape(string(overridesJSON))), nil, nil)
	if code != 200 || prev2Out["canMigrate"] != true {
		t.Fatalf("expected batch preview with override to pass, got %d %v", code, prev2Out)
	}

	code, okOut, _ := p.do("POST", "/api/servers/"+s1+"/nodes/migrate", map[string]any{
		"targetServerId": s2,
		"overrides": map[string]any{
			n2: map[string]any{"port": 52502},
		},
	}, nil)
	if code != 200 {
		t.Fatalf("batch migrate with override: %d %v", code, okOut)
	}
	checkN1, _ = p.store.Node(n1)
	checkN2, _ = p.store.Node(n2)
	if checkN1.ServerID != s2 || checkN1.Port != 15501 || checkN2.ServerID != s2 || checkN2.Port != 52502 {
		t.Fatalf("unexpected migrated nodes: n1=%+v n2=%+v", checkN1, checkN2)
	}

	// Target server completes with a single apply job covering both migrated nodes.
	p.applyAll(agent2)
	checkN1, _ = p.store.Node(n1)
	checkN2, _ = p.store.Node(n2)
	if checkN1.Status != "active" || checkN2.Status != "active" || checkN1.MigratingFromServerID != "" || checkN2.MigratingFromServerID != "" {
		t.Fatalf("expected both nodes active and migration cleared, got n1=%+v n2=%+v", checkN1, checkN2)
	}
}

func TestCertificateDeleteBlockedDuringMigrationSnapshot(t *testing.T) {
	p := newTestMui(t)
	s1, agent1 := setupMigrateOnlineServer(t, p, "cert-src", "203.0.113.10", "a.cert.test", nil)
	s2, agent2 := setupMigrateOnlineServer(t, p, "cert-dst", "203.0.113.20", "b.cert.test", nil)
	certA := uploadTestCert(t, p, "a.cert.test", 60)
	certB := uploadTestCert(t, p, "b.cert.test", 60)

	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": s1, "name": "anytls-cert", "protocol": "anytls", "port": 15600,
		"certificateId": certA, "tlsName": "a.cert.test",
	})
	p.applyAll(agent1)

	code, mOut, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": s2, "certificateId": certB, "tlsName": "b.cert.test",
	}, nil)
	if code != 200 {
		t.Fatalf("migrate anytls: %d %v", code, mOut)
	}

	// While migration is active, old certA is still referenced by MigrationSnapshot -> DELETE must return 409!
	if code, _, _ := p.do("DELETE", "/api/certificates/"+certA, nil, nil); code != 409 {
		t.Fatalf("expected 409 deleting certA during migration dual-serving, got %d", code)
	}

	// After target completes, snapshot is cleared -> certA can be deleted cleanly.
	p.applyAll(agent2)
	if code, out, _ := p.do("DELETE", "/api/certificates/"+certA, nil, nil); code != 200 {
		t.Fatalf("expected 200 deleting certA after migration complete, got %d %v", code, out)
	}
}

func TestNodeMigrateAgentProxyFollows(t *testing.T) {
	p := newTestMui(t)
	s1, agent1 := setupMigrateOnlineServer(t, p, "proxy-old", "203.0.113.10", "", nil)
	s2, agent2 := setupMigrateOnlineServer(t, p, "proxy-new", "203.0.113.20", "", nil)
	clientSrv, clientAgent := setupMigrateOnlineServer(t, p, "behind-proxy", "203.0.113.30", "", nil)

	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": s1, "name": "socks-proxy", "protocol": "socks5", "port": 15700,
		"username": "agentpx", "password": "strong-proxy-password-1",
	})
	p.applyAll(agent1)

	// Point clientSrv's Agent proxy at socks-proxy.
	srvC, err := p.store.Server(clientSrv)
	if err != nil {
		t.Fatal(err)
	}
	srvC.AgentProxyNodeID = nID
	if err := p.store.PutServer(srvC); err != nil {
		t.Fatal(err)
	}
	if err := p.app.syncRoutes(); err != nil {
		t.Fatal(err)
	}
	p.applyAll(agent1)
	p.applyAll(clientAgent)

	// Preview must list behind-proxy under AgentProxies, and block migrating to behind-proxy itself.
	selfPrev := getPreview(t, p, nID, url.Values{"targetServerId": {clientSrv}})
	if selfPrev.CanMigrate {
		t.Fatalf("expected blocker migrating proxy node onto its own user")
	}
	prev := getPreview(t, p, nID, url.Values{"targetServerId": {s2}})
	if !prev.CanMigrate || len(prev.Impact.AgentProxies) != 1 || prev.Impact.AgentProxies[0] != "behind-proxy" {
		t.Fatalf("unexpected proxy preview: %+v", prev)
	}

	// Execute migration to s2 with port 15701.
	code, out, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": s2, "port": 15701,
	}, nil)
	if code != 200 {
		t.Fatalf("migrate proxy: %d %v", code, out)
	}

	// While target s2 has NOT applied yet, clientSrv must NOT receive its switch job (204).
	if jobCode, _, _ := p.do("GET", "/agent/job", nil, clientAgent); jobCode != 204 {
		t.Fatalf("expected clientSrv proxy switch held back until target applies, got %d", jobCode)
	}

	// Once s2 applies cleanly, clientSrv can claim its job pointing to 203.0.113.20:15701!
	p.applyAll(agent2)
	clientDesired, err := p.app.desired(clientSrv)
	if err != nil {
		t.Fatal(err)
	}
	if clientDesired.AgentProxy == nil || clientDesired.AgentProxy.Host != "203.0.113.20" || clientDesired.AgentProxy.Port != 15701 {
		t.Fatalf("expected clientSrv AgentProxy updated to 203.0.113.20:15701, got %+v", clientDesired.AgentProxy)
	}
	p.applyAll(clientAgent)
}

func TestNodeMigrateRoutePublicPortChangeAndDualFirewall(t *testing.T) {
	p := newTestMui(t)
	entryID, entryAgent := setupMigrateOnlineServer(t, p, "entry-pub", "203.0.113.5", "", func(s *shared.Server) {
		s.Roles = []string{shared.RoleEntry}
	})
	exit1, agent1 := setupMigrateOnlineServer(t, p, "exit-pub-1", "203.0.113.15", "", nil)
	exit2, agent2 := setupMigrateOnlineServer(t, p, "exit-pub-2", "203.0.113.25", "", nil)

	// Route-only node (direct=false) so UFW relies exclusively on RouteSources via effectiveNodeAccess.
	nID := createMigrateTestNode(t, p, map[string]any{
		"serverId": exit1, "name": "ss-route-only", "protocol": "ss", "port": 15800, "direct": false,
	})
	code, rtOut, _ := p.do("POST", "/api/routes", map[string]any{
		"name": "rt-pub", "entryServerId": entryID, "nodeId": nID, "port": 16800, "enabled": true,
	}, nil)
	if code != 201 {
		t.Fatalf("create route: %d %v", code, rtOut)
	}
	routeID := rtOut["id"].(string)
	p.applyAll(agent1)
	p.applyAll(entryAgent)

	// Start migration with a different port (15800 -> 15899).
	code, mOut, _ := p.do("POST", "/api/nodes/"+nID+"/migrate", map[string]any{
		"targetServerId": exit2,
		"port":           15899,
	}, nil)
	if code != 200 {
		t.Fatalf("migrate: %d %v", code, mOut)
	}

	// 1) Before target applies: entry forward still points to 203.0.113.15:15800.
	fwdsDuring, err := p.store.Forwards(entryID)
	if err != nil || len(fwdsDuring) == 0 {
		t.Fatalf("entry forwards during migration: %v %+v", err, fwdsDuring)
	}
	for _, f := range fwdsDuring {
		if f.RouteID == routeID && (len(f.Targets) != 1 || f.Targets[0].Host != "203.0.113.15" || f.Targets[0].Port != 15800) {
			t.Fatalf("expected route forward to remain on old server 203.0.113.15:15800, got %+v", f.Targets)
		}
	}
	if jobCode, jobOut, _ := p.do("GET", "/agent/job", nil, entryAgent); jobCode != 204 {
		t.Fatalf("expected no forwards.apply on entry during migration, got %d %v", jobCode, jobOut)
	}

	// 2) Both old and new servers' desired firewall rules admit entry-pub (203.0.113.5).
	oldDesired, err := p.app.desired(exit1)
	if err != nil || len(oldDesired.Nodes) != 1 {
		t.Fatalf("old desired: %v %+v", err, oldDesired.Nodes)
	}
	if oldDesired.Nodes[0].Node.Port != 15800 || oldDesired.Nodes[0].Node.FirewallPolicy != "restricted" || !strings.Contains(oldDesired.Nodes[0].Node.FirewallSources, "203.0.113.5") {
		t.Fatalf("old server dual-serving firewall should admit 203.0.113.5 on :15800, got %+v", oldDesired.Nodes[0].Node)
	}
	newDesired, err := p.app.desired(exit2)
	if err != nil || len(newDesired.Nodes) != 1 {
		t.Fatalf("new desired: %v %+v", err, newDesired.Nodes)
	}
	if newDesired.Nodes[0].Node.Port != 15899 || newDesired.Nodes[0].Node.FirewallPolicy != "restricted" || !strings.Contains(newDesired.Nodes[0].Node.FirewallSources, "203.0.113.5") {
		t.Fatalf("new server firewall should pre-admit 203.0.113.5 on :15899, got %+v", newDesired.Nodes[0].Node)
	}

	// 3) Target applies -> route switches to 203.0.113.25:15899 BEFORE old server teardown is queued.
	p.applyAll(agent2)
	fwdsAfter, err := p.store.Forwards(entryID)
	if err != nil || len(fwdsAfter) == 0 {
		t.Fatalf("entry forwards after completion: %v %+v", err, fwdsAfter)
	}
	for _, f := range fwdsAfter {
		if f.RouteID == routeID && (len(f.Targets) != 1 || f.Targets[0].Host != "203.0.113.25" || f.Targets[0].Port != 15899) {
			t.Fatalf("expected route forward switched to 203.0.113.25:15899, got %+v", f.Targets)
		}
	}
	entryRowID := latestQueuedOpRowID(t, p.store, entryID, "forwards.apply")
	oldRowID := latestQueuedOpRowID(t, p.store, exit1, "nodes.apply")
	if entryRowID <= 0 || oldRowID <= 0 || entryRowID >= oldRowID {
		t.Fatalf("expected route forwards.apply (rowid=%d) queued before old teardown nodes.apply (rowid=%d)", entryRowID, oldRowID)
	}
	oldDesiredAfter, err := p.app.desired(exit1)
	if err != nil || len(oldDesiredAfter.Nodes) != 0 {
		t.Fatalf("expected old server desired empty after completion, got %v %+v", err, oldDesiredAfter.Nodes)
	}
}
