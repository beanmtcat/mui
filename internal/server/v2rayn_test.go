package server

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mui/internal/shared"
)

func TestV2rayNSubscriptionDownloadAndPreview(t *testing.T) {
	l := newRouteLab(t)
	code, route := l.route(map[string]any{"name": "入口 SS", "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true})
	if code != 201 {
		t.Fatalf("route: %d %v", code, route)
	}
	code, node, _ := l.p.do("POST", "/api/nodes", map[string]any{
		"serverId": l.exit, "name": "直连 SS", "protocol": "ss", "method": "2022-blake3-aes-256-gcm", "port": 50011, "direct": true,
	}, nil)
	if code != 201 {
		t.Fatalf("node: %d %v", code, node)
	}
	create := map[string]any{"name": "v2rayN", "format": "v2rayn", "enabled": true,
		"routeIds": []string{route["id"].(string)}, "nodeIds": []string{node["id"].(string)}}
	code, sub, _ := l.p.do("POST", "/api/subscriptions", create, nil)
	if code != 201 {
		t.Fatalf("subscription create: %d %v", code, sub)
	}
	path := strings.TrimPrefix(sub["url"].(string), "https://mui.example.test")
	if code, body := l.p.fetch(path); code != 503 {
		t.Fatalf("credentials not installed yet: %d %s", code, body)
	}
	l.applyAll()
	create["name"] = "v2rayN edited"
	if code, body, _ := l.p.do("PATCH", "/api/subscriptions/"+sub["id"].(string), create, nil); code != 200 {
		t.Fatalf("subscription edit: %d %v", code, body)
	}
	l.applyAll()
	rec := httptest.NewRecorder()
	l.p.handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
	body, err := base64.StdEncoding.DecodeString(rec.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected a direct node and a route: %s", body)
	}
	for i, line := range lines {
		u, err := url.Parse(line)
		if err != nil || u.Scheme != "ss" {
			t.Fatalf("invalid share URI: %s (%v)", line, err)
		}
		credentials, err := base64.RawURLEncoding.DecodeString(u.User.Username())
		parts := strings.Split(string(credentials), ":")
		if err != nil || len(parts) != 3 {
			t.Fatalf("SS 2022 server and subscription keys missing: %s", credentials)
		}
		key, err := base64.StdEncoding.DecodeString(parts[2])
		wantHost, wantSize := "198.51.100.4:50011", 32
		if i == 1 {
			wantHost, wantSize = "entry.example.com:50010", 16
		}
		if u.Host != wantHost || err != nil || len(key) != wantSize {
			t.Fatalf("wrong published address or user key: %s (%v)", line, err)
		}
	}
	code, preview, _ := l.p.do("GET", "/api/subscriptions/"+sub["id"].(string)+"/preview", nil, nil)
	if code != 200 || preview["content"] != rec.Body.String() || len(preview["excluded"].([]any)) != 0 {
		t.Fatalf("preview differs from download: %d %v", code, preview)
	}
}

func TestLegacySubscriptionFiltersMixedMembersAtDownload(t *testing.T) {
	l := newRouteLab(t)
	code, ss, _ := l.p.do("POST", "/api/nodes", map[string]any{
		"serverId": l.exit, "name": "Direct SS", "protocol": "ss", "method": "aes-256-gcm", "port": 50011, "direct": true,
	}, nil)
	if code != 201 {
		t.Fatalf("SS: %d %v", code, ss)
	}
	code, snell, _ := l.p.do("POST", "/api/nodes", map[string]any{
		"serverId": l.exit, "name": "Direct Snell", "protocol": "snell", "port": 50012, "shadowTlsHost": "tls.example.com", "direct": true,
	}, nil)
	if code != 201 {
		t.Fatalf("Snell: %d %v", code, snell)
	}
	code, route := l.route(map[string]any{"name": "Snell route", "entryServerId": l.entry, "nodeId": snell["id"], "enabled": true})
	if code != 201 {
		t.Fatalf("route: %d %v", code, route)
	}
	input := map[string]any{"name": "mixed", "format": "v2rayn", "enabled": true, "nodeIds": []any{ss["id"], snell["id"]}}
	code, sub, _ := l.p.do("POST", "/api/subscriptions", input, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, sub)
	}
	template := "[Proxy]\n{{PROXIES}}\n[Proxy Group]\nMixed = select, {{PROXY_NAMES}}\n[Rule]\nFINAL,Mixed\n"
	code, tpl, _ := l.p.do("POST", "/api/surge-templates", map[string]any{"name": "Mixed", "template": template}, nil)
	if code != 201 {
		t.Fatalf("template: %d %v", code, tpl)
	}
	delete(input, "format")
	input["routeIds"] = []any{route["id"]}
	input["surgeTemplateId"] = tpl["id"]
	api := "/api/subscriptions/" + sub["id"].(string)
	if code, out, _ := l.p.do("PATCH", api, input, nil); code != 200 || out["format"] != "v2rayn" {
		t.Fatalf("edit legacy subscription: %d %v", code, out)
	}
	l.applyAll()
	path := strings.TrimPrefix(sub["url"].(string), l.p.app.PublicURL)
	plain := subscriptionGetUA(l.p, path, "Surge iOS/3348")
	body, err := base64.StdEncoding.DecodeString(plain.Body.String())
	if plain.Code != 200 || err != nil || !strings.HasPrefix(string(body), "ss://") || strings.Contains(string(body), "\n") {
		t.Fatalf("legacy URL should contain only SS: %d %s", plain.Code, plain.Body)
	}
	if code, preview, _ := l.p.do("GET", api+"/preview", nil, nil); code != 200 || preview["content"] != plain.Body.String() || len(preview["excluded"].([]any)) != 2 {
		t.Fatalf("preview should skip Snell node and route: %d %v", code, preview)
	}
	profile := subscriptionGetUA(l.p, path+"?target=auto&profile=1", "Surge iOS/3348")
	if profile.Code != 200 || !strings.Contains(profile.Body.String(), "Mixed = select, Direct SS, Direct Snell, Snell route") {
		t.Fatalf("auto link should use Surge template and all members: %d %s", profile.Code, profile.Body)
	}
	if err := validateSubscriptionNode("v2rayn", shared.Node{Protocol: "anytls"}); err != nil {
		t.Fatalf("AnyTLS must be supported: %v", err)
	}
}
