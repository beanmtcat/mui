package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func importLines(t *testing.T, out map[string]any) map[float64]map[string]any {
	t.Helper()
	raw, ok := out["lines"].([]any)
	if !ok {
		t.Fatalf("no lines: %v", out)
	}
	lines := map[float64]map[string]any{}
	for _, l := range raw {
		m := l.(map[string]any)
		lines[m["line"].(float64)] = m
	}
	return lines
}

func ssLink(method, password, hostPort, name string) string {
	return "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":"+password)) + "@" + hostPort + "#" + name
}

func TestNodeImportParseAndConfirm(t *testing.T) {
	p := newTestMui(t)
	// An external server that already has the address 203.0.113.20 and a node
	// on port 443; an online-Agent server that shares 203.0.113.10.
	code, out, _ := p.do("POST", "/api/servers", map[string]any{"name": "seller", "country": "SG", "ipv4": "203.0.113.20", "roles": []string{"exit"}, "managementMode": "external", "firewallMode": "manual"}, nil)
	if code != 201 {
		t.Fatalf("server: %d %v", code, out)
	}
	sellerID := out["server"].(map[string]any)["id"].(string)
	if code, out, _ := p.do("POST", "/api/nodes", map[string]any{"serverId": sellerID, "name": "old", "protocol": "ss", "method": "aes-256-gcm", "port": 443, "password": "vendor-secret-123", "direct": true, "enabled": true}, nil); code != 201 {
		t.Fatalf("node: %d %v", code, out)
	}
	agentID, _ := p.enroll("agent-exit")

	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	text := strings.Join([]string{
		"# seller list",
		ssLink("aes-256-gcm", "vendor-secret-123", "203.0.113.20:443", "dup-existing"),                     // 2 duplicate of existing
		ssLink("aes-256-gcm", "another-secret-1", "203.0.113.20:8443", "🇸🇬 reuse"),                         // 3 reuse seller
		"ss://2022-blake3-aes-128-gcm:" + strings.ReplaceAll(psk, "=", "%3D") + "@[2001:db8::5]:443#日本 01", // 4 new v6 server, JP
		"socks5://user:pa%3Ass-word@203.0.113.10:1080#on-agent-address",                                    // 5 new external server, not the agent one
		"anytls://secret-pass@node.example.test:443?sni=node.example.test#plain",                           // 6 new server, no region
		"vless://uuid@1.2.3.4:443#v", // 7 unsupported
		ssLink("aes-256-gcm", "another-secret-1", "203.0.113.20:8443", "again"), // 8 duplicate in paste
		ssLink("aes-256-gcm", "short", "203.0.113.30:443", "weak"),              // 9 invalid password
		ssLink("rc4-md5", "long-enough-pass", "203.0.113.30:444", "cipher"),     // 10 invalid method
		"garbage", // 11 unrecognised
	}, "\n")
	code, out, _ = p.do("POST", "/api/nodes/import/parse", map[string]any{"text": text}, nil)
	if code != 200 {
		t.Fatalf("parse: %d %v", code, out)
	}
	if strings.Contains(mustJSON(out), "another-secret-1") || strings.Contains(mustJSON(out), "secret-pass") {
		t.Fatal("parse response echoes passwords")
	}
	lines := importLines(t, out)
	want := map[float64]string{2: importDuplicate, 3: importCreate, 4: importCreate, 5: importCreate, 6: importCreate, 7: importUnsupported, 8: importDuplicate, 9: importInvalid, 10: importInvalid, 11: importInvalid}
	for line, status := range want {
		if lines[line]["status"] != status {
			t.Errorf("line %v: %v, want %s", line, lines[line], status)
		}
	}
	if lines[2]["reason"] != "已存在，将跳过" || lines[8]["reason"] != "与第 3 行重复，将跳过" || lines[7]["reason"] != "VLESS 不支持，将跳过" {
		t.Fatalf("reasons: %v %v %v", lines[2], lines[8], lines[7])
	}
	if !strings.Contains(lines[10]["reason"].(string), "加密方式") || !strings.Contains(lines[9]["reason"].(string), "8") {
		t.Fatalf("validation reasons: %v %v", lines[9], lines[10])
	}
	servers := map[string]map[string]any{}
	for _, s := range out["servers"].([]any) {
		m := s.(map[string]any)
		servers[m["key"].(string)] = m
	}
	if len(servers) != 4 {
		t.Fatalf("servers: %v", out["servers"])
	}
	if s := servers[lines[3]["serverKey"].(string)]; s["id"] != sellerID || s["new"] != false {
		t.Fatalf("seller not reused: %v", s)
	}
	if s := servers[lines[4]["serverKey"].(string)]; s["new"] != true || s["country"] != "JP" || s["name"] != "日本 2001:db8::5" {
		t.Fatalf("v6 server: %v", s)
	}
	agentKey := lines[5]["serverKey"].(string)
	if s := servers[agentKey]; s["new"] != true || s["id"] != nil {
		t.Fatalf("import attached to the online server: %v", s)
	}
	plainKey := lines[6]["serverKey"].(string)
	if s := servers[plainKey]; s["country"] != "" || s["name"] != "node.example.test" {
		t.Fatalf("plain server: %v", s)
	}
	var count int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_servers`).Scan(&count)
	if count != 2 {
		t.Fatalf("parse wrote servers: %d", count)
	}

	// Missing country on a new server, or a ticked invalid line, aborts all.
	confirm := map[string]any{"text": text, "lines": []int{3, 4, 5, 6}, "servers": map[string]any{agentKey: map[string]any{"name": "seller-2", "country": "us"}}}
	code, out, _ = p.do("POST", "/api/nodes/import", confirm, nil)
	if code != 409 || !strings.Contains(mustJSON(out["serverErrors"]), "node.example.test") {
		t.Fatalf("missing country accepted: %d %v", code, out)
	}
	confirm["lines"] = []int{3, 9}
	if code, out, _ = p.do("POST", "/api/nodes/import", confirm, nil); code != 409 || len(out["failed"].([]any)) != 1 {
		t.Fatalf("invalid ticked line accepted: %d %v", code, out)
	}
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_nodes`).Scan(&count)
	if count != 1 {
		t.Fatalf("failed import wrote nodes: %d", count)
	}

	var jobsBefore int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_operations`).Scan(&jobsBefore)
	confirm["lines"] = []int{2, 3, 4, 5, 6, 7}
	confirm["servers"] = map[string]any{agentKey: map[string]any{"name": " seller-2 ", "country": "us"}, plainKey: map[string]any{"name": "plain", "country": "DE"}}
	if code, out, _ = p.do("POST", "/api/nodes/import", confirm, nil); code != 409 || len(out["failed"].([]any)) != 2 {
		t.Fatalf("selected duplicate and unsupported lines must abort: %d %v", code, out)
	}
	confirm["lines"] = []int{3, 4, 5, 6}
	code, out, _ = p.do("POST", "/api/nodes/import", confirm, nil)
	if code != 201 {
		t.Fatalf("import: %d %v", code, out)
	}
	if len(out["nodes"].([]any)) != 4 || len(out["servers"].([]any)) != 3 || len(out["skipped"].([]any)) != 0 {
		t.Fatalf("import result: %v", out)
	}
	byName := map[string]map[string]any{}
	for _, s := range out["servers"].([]any) {
		m := s.(map[string]any)
		byName[m["name"].(string)] = m
		if m["managementMode"] != "external" || m["firewallMode"] != "manual" || m["id"] == agentID {
			t.Fatalf("created server: %v", m)
		}
	}
	if byName["seller-2"]["country"] != "US" || byName["seller-2"]["ipv4"] != "203.0.113.10" || byName["plain"]["domain"] != "node.example.test" || byName["日本 2001:db8::5"]["ipv6"] != "2001:db8::5" {
		t.Fatalf("server fields: %v", byName)
	}
	var nodeIDs []string
	for _, n := range out["nodes"].([]any) {
		m := n.(map[string]any)
		nodeIDs = append(nodeIDs, m["id"].(string))
		if m["singleUser"] != true || m["direct"] != true || m["status"] != "external" || m["serverId"] == agentID {
			t.Fatalf("node: %v", m)
		}
		secret, _ := p.store.NodeSecret(m["id"].(string))
		switch m["protocol"] {
		case "socks5":
			if m["username"] != "user" || secret != "pa:ss-word" {
				t.Fatalf("socks node: %v %q", m, secret)
			}
		case "anytls":
			if m["tlsName"] != "node.example.test" || secret != "secret-pass" {
				t.Fatalf("anytls node: %v", m)
			}
		}
	}
	if agentNodes, _ := p.store.Nodes(agentID); len(agentNodes) != 0 {
		t.Fatalf("nodes on agent server: %v", agentNodes)
	}
	if nodes, _ := p.store.Nodes(sellerID); len(nodes) != 2 {
		t.Fatalf("seller nodes: %d", len(nodes))
	}
	var jobs int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_operations`).Scan(&jobs)
	if jobs != jobsBefore {
		t.Fatalf("import queued jobs: %d", jobs)
	}

	// Imported nodes can go straight into a subscription.
	code, sub, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "imported", "format": "v2rayn", "nodeIds": nodeIDs}, nil)
	if code != 201 {
		t.Fatalf("subscription: %d %v", code, sub)
	}
	path := strings.TrimPrefix(sub["url"].(string), p.app.PublicURL)
	code, body := p.fetch(path + "?target=uri")
	decoded, _ := base64.StdEncoding.DecodeString(body)
	if code != 200 || !strings.Contains(string(decoded), "@203.0.113.20:8443") || !strings.Contains(string(decoded), "@[2001:db8::5]:443") {
		t.Fatalf("subscription body: %d %s", code, decoded)
	}
	if code, body := p.fetch(path + "?target=sing-box"); code != 200 || !strings.Contains(body, `"anytls"`) || !strings.Contains(body, "node.example.test") || !strings.Contains(body, `"socks"`) {
		t.Fatalf("sing-box body: %d %s", code, body)
	}

	// Importing the same text again creates nothing.
	code, out, _ = p.do("POST", "/api/nodes/import/parse", map[string]any{"text": text}, nil)
	for line, l := range importLines(t, out) {
		if l["status"] == importCreate {
			t.Fatalf("line %v importable again: %v", line, l)
		}
	}
	if code, out, _ = p.do("POST", "/api/nodes/import", confirm, nil); code != 409 {
		t.Fatalf("second import: %d %v", code, out)
	}
}

func TestNodeImportPortConflictWithinPaste(t *testing.T) {
	p := newTestMui(t)
	text := ssLink("aes-256-gcm", "long-enough-1", "203.0.113.40:443", "a") + "\n" +
		"anytls://long-enough-2@203.0.113.40:443?sni=x.example.test#b"
	_, out, _ := p.do("POST", "/api/nodes/import/parse", map[string]any{"text": text}, nil)
	lines := importLines(t, out)
	if lines[1]["status"] != importCreate || lines[2]["status"] != importInvalid || !strings.Contains(lines[2]["reason"].(string), "端口") {
		t.Fatalf("lines: %v", lines)
	}
	// Unticking the first line frees the port for the second at confirm time;
	// the preview cannot tick an invalid line, so confirm reports it instead.
	code, out, _ := p.do("POST", "/api/nodes/import", map[string]any{"text": text, "lines": []int{2}, "servers": map[string]any{"addr:203.0.113.40": map[string]any{"name": "x", "country": "SG"}}}, nil)
	if code != 201 || len(out["nodes"].([]any)) != 1 {
		t.Fatalf("confirm unticked conflict: %d %v", code, out)
	}
}

func TestNodeImportRejectsBadRequests(t *testing.T) {
	p := newTestMui(t)
	for name, body := range map[string]map[string]any{
		"empty":     {"text": "\n# only a comment\n"},
		"too large": {"text": strings.Repeat("a", 256<<10+1)},
		"too many":  {"text": strings.Repeat("vless://x\n", 501)},
	} {
		if code, out, _ := p.do("POST", "/api/nodes/import/parse", body, nil); code != 400 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code, out, _ := p.do("POST", "/api/nodes/import", map[string]any{"text": "vless://x", "lines": []int{}}, nil); code != 400 {
		t.Errorf("no lines: %d %v", code, out)
	}
	if code, out, _ := p.do("POST", "/api/nodes/import/parse", map[string]any{"text": "x", "extra": 1}, nil); code != 400 {
		t.Errorf("unknown field: %d %v", code, out)
	}
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, httptest.NewRequest("POST", "/api/nodes/import/parse", strings.NewReader(`{"text":"x"}`)))
	if rec.Code < 400 {
		t.Errorf("unauthenticated parse: %d", rec.Code)
	}
}

func TestNodeImportServerAliases(t *testing.T) {
	p := newTestMui(t)
	code, out, _ := p.do("POST", "/api/servers", map[string]any{
		"name": "seller", "country": "SG", "domain": "edge.example.test", "ipv4": "203.0.113.20",
		"roles": []string{"exit"}, "managementMode": "external", "firewallMode": "manual",
	}, nil)
	if code != 201 {
		t.Fatalf("server: %d %v", code, out)
	}
	text := ssLink("aes-256-gcm", "test-password", "203.0.113.20:443", "via-ip") + "\n" +
		ssLink("aes-256-gcm", "test-password", "edge.example.test:443", "via-domain")
	_, out, _ = p.do("POST", "/api/nodes/import/parse", map[string]any{"text": text}, nil)
	lines := importLines(t, out)
	if lines[1]["status"] != importCreate || lines[2]["status"] != importInvalid || !strings.Contains(lines[2]["reason"].(string), "端口") {
		t.Fatalf("alias port conflict missed: %v", lines)
	}
	req := map[string]any{"text": text, "lines": []int{1, 2}}
	if code, _, _ := p.do("POST", "/api/nodes/import", req, nil); code != 409 {
		t.Fatalf("alias conflict accepted: %d", code)
	}
	req["lines"] = []int{1}
	code, out, _ = p.do("POST", "/api/nodes/import", req, nil)
	if code != 201 {
		t.Fatalf("import: %d %v", code, out)
	}
	id := out["nodes"].([]any)[0].(map[string]any)["id"].(string)
	code, sub, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "ip", "format": "auto", "nodeIds": []string{id}}, nil)
	if code != 201 {
		t.Fatalf("subscription: %d %v", code, sub)
	}
	code, body := p.fetch(strings.TrimPrefix(sub["url"].(string), p.app.PublicURL) + "?target=mihomo")
	if code != 200 || !strings.Contains(body, "server: 203.0.113.20") || strings.Contains(body, "edge.example.test") {
		t.Fatalf("import address changed: %d %s", code, body)
	}
	_, out, _ = p.do("POST", "/api/nodes/import/parse", map[string]any{"text": text}, nil)
	if importLines(t, out)[1]["status"] != importDuplicate {
		t.Fatal("original IP no longer deduplicated")
	}
}

func TestNodeImportStaleSelectionRollsBack(t *testing.T) {
	p := newTestMui(t)
	text := ssLink("aes-256-gcm", "test-password", "203.0.113.21:443", "日本") + "\n" +
		ssLink("aes-256-gcm", "test-password", "203.0.113.22:443", "香港")
	req := map[string]any{"text": text}
	_, out, _ := p.do("POST", "/api/nodes/import/parse", req, nil)
	lines := importLines(t, out)
	if lines[1]["status"] != importCreate || lines[2]["status"] != importCreate {
		t.Fatalf("preview: %v", out)
	}
	req["lines"] = []int{1}
	if code, out, _ := p.do("POST", "/api/nodes/import", req, nil); code != 201 {
		t.Fatalf("first import: %d %v", code, out)
	}
	for _, line := range []int{1, 99} {
		req["lines"] = []int{line, 2}
		code, out, _ := p.do("POST", "/api/nodes/import", req, nil)
		if code != 409 || len(out["failed"].([]any)) != 1 || out["failed"].([]any)[0].(map[string]any)["line"] != float64(line) {
			t.Fatalf("stale selection: %d %v", code, out)
		}
		nodes, err := p.store.Nodes("")
		if err != nil || len(nodes) != 1 {
			t.Fatalf("partial node import: %v %v", nodes, err)
		}
		servers, err := p.store.Servers()
		if err != nil || len(servers) != 1 {
			t.Fatalf("partial server import: %v %v", servers, err)
		}
	}
}
