package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"mui/internal/shared"
)

func subscriptionGet(p *testMui, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if p.cookie != nil {
		req.AddCookie(p.cookie)
	}
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, req)
	return rec
}

func TestSubscriptionTargets(t *testing.T) {
	p := newTestMui(t)
	serverID, agent := p.enroll("targets")
	if code, out, _ := p.do("POST", "/agent/report", map[string]any{"agentVersion": "0.5.0", "multiUserStats": true, "ufwStatus": "active", "nodeFirewallPolicies": true}, agent); code != 200 {
		t.Fatalf("Agent: %d %v", code, out)
	}
	newNode := func(name string, port int, method string) string {
		code, node, _ := p.do("POST", "/api/nodes", map[string]any{"direct": true, "serverId": serverID, "name": name, "protocol": "ss", "port": port, "method": method}, nil)
		if code != 201 {
			t.Fatalf("node: %d %v", code, node)
		}
		p.applyNext(agent, "success")
		return node["id"].(string)
	}
	aead := newNode("AEAD", 50101, "aes-256-gcm")
	multi := newNode("SS2022", 50102, "2022-blake3-aes-128-gcm")
	expires := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	sub := shared.Subscription{ID: ID(), Name: "targets", Format: "surge", NodeIDs: []string{aead, multi}, Enabled: true, ExpiresAt: &expires}
	only2022 := shared.Subscription{ID: ID(), Name: "only 2022", Format: "surge", NodeIDs: []string{multi}, Enabled: true}
	token, token2022 := Token(), Token()
	for _, row := range []struct {
		sub   shared.Subscription
		token string
	}{{sub, token}, {only2022, token2022}} {
		if _, err := p.store.DB.Exec(`INSERT INTO mui_subscriptions(id,data,token_hash) VALUES($1,$2,$3)`, row.sub.ID, Marshal(row.sub), Hash(row.token)); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.app.queueSubscriptionApply([]string{aead, multi}); err != nil {
		t.Fatal(err)
	}
	p.applyNext(agent, "success")
	if _, err := p.store.DB.Exec(`INSERT INTO mui_user_totals(node_id,subscription_id,uplink,downlink) VALUES($1,$2,100,2000),($3,$2,5,7)`, aead, sub.ID, multi); err != nil {
		t.Fatal(err)
	}

	plain := subscriptionGet(p, "/s/"+token)
	if plain.Code != 200 || !strings.HasPrefix(plain.Body.String(), "[Proxy]\nAEAD = ss,") {
		t.Fatalf("default format: %d %s", plain.Code, plain.Body)
	}
	wantInfo := fmt.Sprintf("upload=105; download=2007; total=0; expire=%d", expires.Unix())
	if got := plain.Header().Get("Subscription-Userinfo"); got != wantInfo {
		t.Fatalf("subscription-userinfo = %q, want %q", got, wantInfo)
	}
	if plain.Header().Get("X-Content-Type-Options") != "nosniff" || plain.Header().Get("Profile-Update-Interval") != "12" || plain.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing headers: %v", plain.Header())
	}
	if explicit := subscriptionGet(p, "/s/"+token+"?target=surge"); explicit.Body.String() != plain.Body.String() {
		t.Fatalf("?target=surge differs from the default output:\n%s", explicit.Body)
	}

	for _, target := range []string{"mihomo", "clash"} {
		rec := subscriptionGet(p, "/s/"+token+"?target="+target)
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if rec.Code != 200 || yaml.Unmarshal(rec.Body.Bytes(), &doc) != nil || len(doc.Proxies) != 1 || doc.Proxies[0]["name"] != "AEAD" {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
		if rec.Header().Get("Content-Disposition") != `attachment; filename="MUI.yaml"` {
			t.Fatalf("%s: %v", target, rec.Header())
		}
	}
	sb := subscriptionGet(p, "/s/"+token+"?target=sing-box")
	var outbounds map[string][]map[string]any
	if sb.Code != 200 || !strings.HasPrefix(sb.Header().Get("Content-Type"), "application/json") || json.Unmarshal(sb.Body.Bytes(), &outbounds) != nil || len(outbounds["outbounds"]) != 2 {
		t.Fatalf("sing-box target: %d %s", sb.Code, sb.Body)
	}
	if rec := subscriptionGet(p, "/s/"+token+"?target=quanx"); rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "shadowsocks=") || strings.Count(rec.Body.String(), "\n") != 1 {
		t.Fatalf("quanx: %d %s", rec.Code, rec.Body)
	}
	if rec := subscriptionGet(p, "/s/"+token+"?target=bogus"); rec.Code != 400 || !strings.Contains(rec.Body.String(), "mihomo") {
		t.Fatalf("unknown target: %d %s", rec.Code, rec.Body)
	}
	// Stash has no complete configuration (it does not reuse Mihomo's).
	if rec := subscriptionGet(p, "/s/"+token+"?target=stash&profile=1"); rec.Code != 400 {
		t.Fatalf("profile for stash: %d %s", rec.Code, rec.Body)
	}
	profile := subscriptionGet(p, "/s/"+token+"?target=surge&profile=1")
	header, body, ok := strings.Cut(profile.Body.String(), "\n\n")
	if profile.Code != 200 || !ok || !strings.Contains(header, token+"?target=surge&profile=1 interval=") {
		t.Fatalf("surge profile via target: %d %s", profile.Code, profile.Body)
	}
	code, preview, _ := p.do("GET", "/api/subscriptions/"+sub.ID+"/preview?target=surge&profile=1", nil, nil)
	if code != 200 || preview["content"] != body || !strings.Contains(fmt.Sprint(preview["notice"]), "自动更新地址") {
		t.Fatalf("legacy preview must omit only the managed URL: %d %v", code, preview)
	}
	// SS 2022 multi-user is untested in Quantumult X: nothing to serve.
	if rec := subscriptionGet(p, "/s/"+token2022+"?target=quanx"); rec.Code != 503 || !strings.Contains(rec.Body.String(), "待实测") {
		t.Fatalf("no node for the target: %d %s", rec.Code, rec.Body)
	}
	if rec := subscriptionGet(p, "/s/"+token2022); rec.Code != 200 {
		t.Fatalf("default format must still serve: %d %s", rec.Code, rec.Body)
	}

	rows, err := p.store.DB.Query(`SELECT target FROM mui_subscription_access WHERE subscription_id=$1 ORDER BY at_ms, id`, sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	logged := map[string]bool{}
	for rows.Next() {
		var target string
		_ = rows.Scan(&target)
		logged[target] = true
	}
	rows.Close()
	for _, want := range []string{"surge", "mihomo", "sing-box", "quanx", "surge-profile"} {
		if !logged[want] {
			t.Fatalf("access log lacks %q: %v", want, logged)
		}
	}
	if rec := subscriptionGet(p, "/api/clients/accesses?subscriptionId="+sub.ID); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"target":"mihomo"`) {
		t.Fatalf("access log API: %d %s", rec.Code, rec.Body)
	}

	code, preview, _ = p.do("GET", "/api/subscriptions/"+sub.ID+"/preview?target=quanx", nil, nil)
	if code != 200 || preview["target"] != "quanx" || preview["count"] != float64(1) || !strings.Contains(fmt.Sprint(preview["excluded"]), "SS2022: SS 2022 在 Quantumult X 中待实测") {
		t.Fatalf("preview: %d %v", code, preview)
	}
	if code, out, _ := p.do("GET", "/api/subscriptions/"+sub.ID+"/preview?target=nope", nil, nil); code != 400 {
		t.Fatalf("preview unknown target: %d %v", code, out)
	}
}

func subscriptionGetUA(p *testMui, path, ua string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, req)
	return rec
}

func TestClientTarget(t *testing.T) {
	for ua, want := range map[string]string{
		"Surge iOS/3348":          "surge",
		"Surge Mac/2836":          "surge",
		"Stash/2.4.0 Clash/1.9.0": "stash",
		"Shadowrocket/2070 CFNetwork/1494.0.7 Darwin/23.4.0": "uri",
		"Quantumult%20X/1.4.1":                               "quanx",
		"Loon/3.2.1":                                         "loon",
		"SFI/1.10.0 (iOS 17.5; sing-box 1.10.0)":             "sing-box",
		"sing-box 1.12.0":                                    "sing-box",
		"clash-verge/v2.0.3":                                 "mihomo",
		"FlClash/v0.8.80 clash-verge Platform/android":       "mihomo",
		"ClashMetaForAndroid/2.11.1.Meta":                    "mihomo",
		"mihomo/1.18.5":                                      "mihomo",
		"clash.meta":                                         "mihomo",
		"v2rayN/7.0.1":                                       "v2rayn",
		"v2rayNG/1.9.16":                                     "v2rayn",
		"Egern/1.0":                                          "uri",
		"NekoBox/1.3":                                        "uri",
		"curl/8.7.1":                                         "uri",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)": "uri",
		"": "uri",
	} {
		if got := clientTarget(ua); got != want {
			t.Errorf("clientTarget(%q) = %q, want %q", ua, got, want)
		}
	}
}

func TestAutoSubscriptionAndMihomoProfile(t *testing.T) {
	p := newTestMui(t)
	serverID, agent := p.enroll("auto")
	if code, out, _ := p.do("POST", "/agent/report", map[string]any{"agentVersion": "0.5.0", "multiUserStats": true, "ufwStatus": "active", "nodeFirewallPolicies": true}, agent); code != 200 {
		t.Fatalf("Agent: %d %v", code, out)
	}
	code, node, _ := p.do("POST", "/api/nodes", map[string]any{"direct": true, "serverId": serverID, "name": "AEAD", "protocol": "ss", "port": 50201, "method": "aes-256-gcm"}, nil)
	if code != 201 {
		t.Fatalf("node: %d %v", code, node)
	}
	p.applyNext(agent, "success")
	nodeID := node["id"].(string)

	if code, out, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "bad", "format": "sing-box", "surgeTemplateId": "default-x", "nodeIds": []string{nodeID}}, nil); code != 400 || !strings.Contains(fmt.Sprint(out), "Surge 模板不存在") {
		t.Fatalf("a missing Surge template: %d %v", code, out)
	}
	if code, out, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "bad", "format": "sing-box", "mihomoTemplateId": "missing", "nodeIds": []string{nodeID}}, nil); code != 400 || !strings.Contains(fmt.Sprint(out), "Mihomo 模板不存在") {
		t.Fatalf("a missing Mihomo template: %d %v", code, out)
	}
	code, created, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "auto", "nodeIds": []string{nodeID}}, nil)
	if code != 201 || created["format"] != "auto" {
		t.Fatalf("auto subscription: %d %v", code, created)
	}
	path := strings.TrimPrefix(created["url"].(string), "https://mui.example.test")

	for ua, prefix := range map[string]string{
		"Surge iOS/3348":          "[Proxy]\nAEAD = ss,",
		"clash-verge/v2.0.3":      "proxies:\n  - name: AEAD",
		"SFI/1.10.0":              "{\n  \"outbounds\"",
		"Quantumult%20X/1.4.1":    "shadowsocks=",
		"Unknown/1.0":             "c3M6Ly",
		"Shadowrocket/2070 x/1.0": "c3M6Ly",
	} {
		rec := subscriptionGetUA(p, path, ua)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), prefix) || rec.Header().Get("Vary") != "User-Agent" {
			t.Fatalf("%s: %d %q %v", ua, rec.Code, rec.Body.String(), rec.Header())
		}
	}
	// ?target= wins over the User-Agent and does not vary.
	if rec := subscriptionGetUA(p, path+"?target=loon", "Surge iOS/3348"); rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "AEAD = Shadowsocks,") || rec.Header().Get("Vary") != "" {
		t.Fatalf("target over UA: %d %s", rec.Code, rec.Body)
	}
	// The same ?profile=1 link installs in Surge and in Mihomo clients.
	if rec := subscriptionGetUA(p, path+"?profile=1", "Surge Mac/2836"); rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "#!MANAGED-CONFIG ") {
		t.Fatalf("auto Surge profile: %d %s", rec.Code, rec.Body)
	}
	mihomo := subscriptionGetUA(p, path+"?profile=1", "mihomo/1.19.0")
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
		Groups  []map[string]any `yaml:"proxy-groups"`
		Rules   []string         `yaml:"rules"`
	}
	if mihomo.Code != 200 || yaml.Unmarshal(mihomo.Body.Bytes(), &doc) != nil || len(doc.Proxies) != 1 || len(doc.Groups) == 0 || doc.Rules[len(doc.Rules)-1] != "MATCH,漏网之鱼" || mihomo.Header().Get("Content-Disposition") != `attachment; filename="MUI.yaml"` {
		t.Fatalf("auto Mihomo profile: %d %v\n%s", mihomo.Code, mihomo.Header(), mihomo.Body)
	}
	if rec := subscriptionGetUA(p, path+"?profile=1", "Shadowrocket/2070"); rec.Code != 400 {
		t.Fatalf("profile for a client without one: %d %s", rec.Code, rec.Body)
	}
	if rec := subscriptionGetUA(p, path+"?target=auto", "Loon/3.2"); rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "AEAD = Shadowsocks,") || rec.Header().Get("Vary") != "User-Agent" {
		t.Fatalf("target=auto: %d %s", rec.Code, rec.Body)
	}

	// Mihomo templates: validation, use, and protection while in use.
	if code, out, _ := p.do("POST", "/api/mihomo-templates", map[string]any{"name": "坏模板", "template": "rules:\n  - MATCH,DIRECT\n"}, nil); code != 400 || !strings.Contains(fmt.Sprint(out), "{{PROXY_NAMES}}") {
		t.Fatalf("invalid Mihomo template: %d %v", code, out)
	}
	custom := "mode: rule\nproxy-groups:\n  - name: 我的组\n    type: select\n    proxies: [\"{{PROXY_NAMES}}\"]\nrules:\n  - MATCH,我的组\n"
	if code, out, _ := p.do("POST", "/api/mihomo-templates", map[string]any{"name": "重复键", "template": custom + "rules: []\n"}, nil); code != 400 || !strings.Contains(fmt.Sprint(out), "重复") {
		t.Fatalf("duplicate rules key: %d %v", code, out)
	}
	code, tpl, _ := p.do("POST", "/api/mihomo-templates", map[string]any{"name": "自定义", "template": custom}, nil)
	if code != 201 {
		t.Fatalf("create Mihomo template: %d %v", code, tpl)
	}
	code, list, _ := p.do("GET", "/api/mihomo-templates", nil, nil)
	_ = list
	if code != 200 {
		t.Fatalf("list Mihomo templates: %d", code)
	}
	if rec := subscriptionGet(p, "/api/mihomo-templates"); !strings.Contains(rec.Body.String(), `"id":"default"`) || !strings.Contains(rec.Body.String(), "MATCH,漏网之鱼") {
		t.Fatalf("default Mihomo template: %s", rec.Body)
	}
	created["mihomoTemplateId"] = tpl["id"]
	if code, out, _ := p.do("PATCH", "/api/subscriptions/"+created["id"].(string), created, nil); code != 200 || out["mihomoTemplateId"] != tpl["id"] {
		t.Fatalf("assign Mihomo template: %d %v", code, out)
	}
	if rec := subscriptionGetUA(p, path+"?target=mihomo&profile=1", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "name: 我的组") || strings.Contains(rec.Body.String(), "漏网之鱼") {
		t.Fatalf("custom Mihomo template not used: %d %s", rec.Code, rec.Body)
	}
	if code, preview, _ := p.do("GET", "/api/subscriptions/"+created["id"].(string)+"/preview?target=clash&profile=1", nil, nil); code != 200 || !strings.Contains(fmt.Sprint(preview["content"]), "name: 我的组") {
		t.Fatalf("custom template missing from preview: %d %v", code, preview)
	}
	if code, out, _ := p.do("DELETE", "/api/mihomo-templates/"+tpl["id"].(string), nil, nil); code != 409 {
		t.Fatalf("delete a template in use: %d %v", code, out)
	}
	if code, out, _ := p.do("DELETE", "/api/mihomo-templates/default", nil, nil); code != 409 {
		t.Fatalf("delete the default template: %d %v", code, out)
	}
	rows, err := p.store.DB.Query(`SELECT target FROM mui_subscription_access WHERE subscription_id=$1`, created["id"])
	if err != nil {
		t.Fatal(err)
	}
	logged := map[string]bool{}
	for rows.Next() {
		var target string
		_ = rows.Scan(&target)
		logged[target] = true
	}
	rows.Close()
	for _, want := range []string{"surge", "mihomo", "sing-box", "quanx", "uri", "loon", "surge-profile", "mihomo-profile"} {
		if !logged[want] {
			t.Fatalf("access log lacks %q: %v", want, logged)
		}
	}
}

func TestAutoEmptyAndProfilePreviews(t *testing.T) {
	p := newTestMui(t)
	text := "anytls://example-pass@node.example.test:443#日本\n" +
		ssLink("aes-256-gcm", "test-password", "edge.example.test:443", "DIRECT") + "\n" +
		ssLink("aes-256-gcm", "test-password", "edge.example.test:8443", "regular")
	code, out, _ := p.do("POST", "/api/nodes/import", map[string]any{"text": text, "lines": []int{1, 2, 3}, "servers": map[string]any{"addr:edge.example.test": map[string]string{"name": "edge", "country": "JP"}}}, nil)
	if code != 201 {
		t.Fatalf("import: %d %v", code, out)
	}
	var ids []string
	for _, n := range out["nodes"].([]any) {
		ids = append(ids, n.(map[string]any)["id"].(string))
	}
	newSub := func(nodes []string) (string, string) {
		code, sub, _ := p.do("POST", "/api/subscriptions", map[string]any{"name": "auto", "format": "auto", "nodeIds": nodes}, nil)
		if code != 201 {
			t.Fatalf("create: %d %v", code, sub)
		}
		return strings.TrimPrefix(sub["url"].(string), p.app.PublicURL), "/api/subscriptions/" + sub["id"].(string) + "/preview"
	}
	path, preview := newSub(ids[:1])
	for _, ua := range []string{"Stash/2.4", "Shadowrocket/2070", "Unknown/1.0"} {
		for _, suffix := range []string{"", "?target=auto"} {
			r := subscriptionGetUA(p, path+suffix, ua)
			if r.Code != 503 || !strings.Contains(r.Body.String(), "待实测") || r.Header().Get("Vary") != "User-Agent" {
				t.Errorf("%s %s: %d %s", ua, suffix, r.Code, r.Body)
			}
		}
	}
	code, out, _ = p.do("POST", "/api/subscriptions/compatibility", map[string]any{"nodeIds": ids[:1]}, nil)
	if code != 200 || out["mihomo"] != nil || !strings.Contains(mustJSON(out["stash"]), "日本") || strings.Contains(mustJSON(out), "example-pass") {
		t.Fatalf("draft warnings: %d %v", code, out)
	}
	if rec := subscriptionGet(p, preview+"?target=stash&profile=1"); rec.Code != 400 {
		t.Fatalf("invalid preview %d", rec.Code)
	}
	onlyReserved, reservedPreview := newSub(ids[1:2])
	mixed, mixedPreview := newSub(ids[1:])
	for _, target := range []string{"mihomo", "surge"} {
		q := "?target=" + target
		code, list, _ := p.do("GET", reservedPreview+q, nil, nil)
		if code != 200 || list["count"] != float64(1) {
			t.Fatalf("list: %v", list)
		}
		q += "&profile=1"
		code, blocked, _ := p.do("GET", reservedPreview+q, nil, nil)
		if code != 200 || blocked["count"] != float64(0) || blocked["content"] != "" || blocked["problem"] == "" || !strings.Contains(mustJSON(blocked["excluded"]), "DIRECT") {
			t.Fatalf("blocked: %d %v", code, blocked)
		}
		if rec := subscriptionGet(p, onlyReserved+q); rec.Code != 503 {
			t.Fatalf("blocked download: %d", rec.Code)
		}
		code, prev, _ := p.do("GET", mixedPreview+q, nil, nil)
		_, summary, _ := p.do("GET", mixedPreview+q+"&summary=1", nil, nil)
		if summary["content"] != "" || summary["count"] != prev["count"] || mustJSON(summary["excluded"]) != mustJSON(prev["excluded"]) {
			t.Fatalf("expected preview diagnostics without configuration: %v", summary)
		}
		rec := subscriptionGet(p, mixed+q)
		if code != 200 || rec.Code != 200 || prev["count"] != float64(1) || prev["content"] != rec.Body.String() || !strings.Contains(mustJSON(prev["excluded"]), "DIRECT") {
			t.Fatalf("preview mismatch: %d %v", code, prev)
		}
	}
	var count int
	if err := p.store.DB.QueryRow("SELECT COUNT(*) FROM mui_subscription_access").Scan(&count); err != nil || count != 2 {
		t.Fatalf("previews/failed downloads logged: %d %v", count, err)
	}
}
