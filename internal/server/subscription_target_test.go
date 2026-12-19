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
	if rec := subscriptionGet(p, "/s/"+token+"?target=mihomo&profile=1"); rec.Code != 400 {
		t.Fatalf("profile for mihomo: %d %s", rec.Code, rec.Body)
	}
	if rec := subscriptionGet(p, "/s/"+token+"?target=surge&profile=1"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "?target=surge&profile=1 interval=") {
		t.Fatalf("surge profile via target: %d %s", rec.Code, rec.Body)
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

	code, preview, _ := p.do("GET", "/api/subscriptions/"+sub.ID+"/preview?target=quanx", nil, nil)
	if code != 200 || preview["target"] != "quanx" || preview["count"] != float64(1) || !strings.Contains(fmt.Sprint(preview["excluded"]), "SS2022: SS 2022 在 Quantumult X 中待实测") {
		t.Fatalf("preview: %d %v", code, preview)
	}
	if code, out, _ := p.do("GET", "/api/subscriptions/"+sub.ID+"/preview?target=nope", nil, nil); code != 400 {
		t.Fatalf("preview unknown target: %d %v", code, out)
	}
}
