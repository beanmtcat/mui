package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"mui/internal/shared"
)

func TestRouteClientAddressModesAndLegacyByteParity(t *testing.T) {
	l := newRouteLab(t)
	p := l.p
	// Give entry server all three: domain, ipv4, ipv6.
	entry, err := p.store.Server(l.entry)
	if err != nil {
		t.Fatal(err)
	}
	entry.IPv6 = "2001:db8::1"
	if err := p.store.PutServer(entry); err != nil {
		t.Fatal(err)
	}

	makeRoute := func(name, mode, custom string) string {
		t.Helper()
		body := map[string]any{
			"name":          name,
			"entryServerId": l.entry,
			"nodeId":        l.nodeID,
			"enabled":       true,
			"hops":          []map[string]any{},
		}
		if mode != "" {
			body["clientAddressMode"] = mode
		}
		if custom != "" {
			body["clientAddress"] = custom
		}
		code, out := l.route(body)
		if code != http.StatusCreated {
			t.Fatalf("create route %s (%s): %d %v", name, mode, code, out)
		}
		return out["id"].(string)
	}

	rtAuto := makeRoute("auto-rt", "", "ignored.example.com")
	rtDomain := makeRoute("domain-rt", "domain", "ignored.example.com")
	rtIPv4 := makeRoute("v4-rt", "ipv4", "ignored.example.com")
	rtIPv6 := makeRoute("v6-rt", "ipv6", "ignored.example.com")
	rtCustom := makeRoute("custom-rt", "custom", " 2001:DB8:0::99 ")

	// Non-custom modes must clear ClientAddress before persisting.
	storedRoutes, err := p.store.Routes()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]shared.Route{}
	for _, r := range storedRoutes {
		byID[r.ID] = r
	}
	for _, id := range []string{rtAuto, rtDomain, rtIPv4, rtIPv6} {
		if byID[id].ClientAddress != "" {
			t.Fatalf("non-custom route %s retained ClientAddress = %q", id, byID[id].ClientAddress)
		}
	}
	if byID[rtCustom].ClientAddress != "2001:db8::99" {
		t.Fatalf("custom IPv6 not normalized: got %q", byID[rtCustom].ClientAddress)
	}

	l.applyAll()

	// Create subscriptions for all three formats and verify PublishAddress & rendering.
	createSub := func(name, format string, routeIDs []string) shared.Subscription {
		t.Helper()
		code, out, _ := p.do("POST", "/api/subscriptions", map[string]any{
			"name": name, "format": format, "routeIds": routeIDs, "enabled": true,
		}, nil)
		if code != http.StatusCreated {
			t.Fatalf("create sub %s: %d %v", format, code, out)
		}
		l.applyAll()
		subs, err := p.store.Subscriptions()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range subs {
			if s.ID == out["id"].(string) {
				return s
			}
		}
		t.Fatalf("subscription %s not found", name)
		return shared.Subscription{}
	}

	allIDs := []string{rtAuto, rtDomain, rtIPv4, rtIPv6, rtCustom}
	subSB := createSub("sb", "sing-box", allIDs)
	subSurge := createSub("surge", "surge", allIDs)
	subV2 := createSub("v2", "v2rayn", allIDs)

	items, skipped, _, err := p.app.subscriptionItems(subSB, nil)
	if err != nil || len(skipped) != 0 || len(items) != 5 {
		t.Fatalf("subscriptionItems: len=%d skipped=%v err=%v", len(items), skipped, err)
	}
	wantAddr := map[string]string{
		"auto-rt":   "entry.example.com",
		"domain-rt": "entry.example.com",
		"v4-rt":     "198.51.100.1",
		"v6-rt":     "2001:db8::1",
		"custom-rt": "2001:db8::99",
	}
	for _, it := range items {
		if wantAddr[it.Node.Name] != it.Node.PublishAddress {
			t.Fatalf("route %s PublishAddress = %q, want %q", it.Node.Name, it.Node.PublishAddress, wantAddr[it.Node.Name])
		}
	}

	// Verify exact output in all three formats for IPv6 route.
	v6Port := byID[rtIPv6].Port
	sbBytes, _, err := shared.RenderSubscription("sing-box", items)
	if err != nil {
		t.Fatal(err)
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbBytes, &sbDoc); err != nil {
		t.Fatal(err)
	}
	foundV6SB := false
	for _, ob := range sbDoc.Outbounds {
		if ob["tag"] == "v6-rt" && ob["server"] == "2001:db8::1" {
			foundV6SB = true
		}
	}
	if !foundV6SB {
		t.Fatalf("sing-box missing IPv6 server: %s", string(sbBytes))
	}

	surgeItems, _, _, err := p.app.subscriptionItems(subSurge, nil)
	if err != nil {
		t.Fatal(err)
	}
	surgeBytes, surgeExcluded, err := shared.RenderSubscription("surge", surgeItems)
	if err != nil || len(surgeExcluded) != 0 {
		t.Fatalf("surge render: excluded=%v err=%v", surgeExcluded, err)
	}
	wantSurgeSnippet := ", 2001:db8::1, " + strconvItoa(v6Port) + ","
	if !strings.Contains(string(surgeBytes), wantSurgeSnippet) {
		t.Fatalf("surge missing %q:\n%s", wantSurgeSnippet, string(surgeBytes))
	}

	v2Items, _, _, err := p.app.subscriptionItems(subV2, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, v2Excluded, err := shared.RenderSubscription("v2rayn", v2Items)
	if err != nil || len(v2Excluded) != 0 {
		t.Fatalf("v2rayn render: excluded=%v err=%v", v2Excluded, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(v2Bytes))
	if err != nil {
		t.Fatal(err)
	}
	wantURIHost := "@[2001:db8::1]:" + strconvItoa(v6Port)
	if !strings.Contains(string(decoded), wantURIHost) {
		t.Fatalf("v2rayn missing %q:\n%s", wantURIHost, string(decoded))
	}
	for _, it := range v2Items {
		if it.Node.Name == "v6-rt" {
			uri, err := shared.ShareURI(it)
			if err != nil || !strings.Contains(uri, wantURIHost) {
				t.Fatalf("ShareURI = %q err=%v, want %q", uri, err, wantURIHost)
			}
		}
	}

	// Byte-for-byte parity check for legacy auto route (ClientAddressMode == "").
	legacySub := createSub("legacy", "surge", []string{rtAuto})
	legacyItems, _, _, err := p.app.subscriptionItems(legacySub, nil)
	if err != nil || len(legacyItems) != 1 {
		t.Fatalf("legacyItems: %d %v", len(legacyItems), err)
	}
	legacyActual, _, err := shared.RenderSubscription("surge", legacyItems)
	if err != nil {
		t.Fatal(err)
	}
	expectedItem := legacyItems[0]
	expectedItem.Node.PublishAddress = clientAddress(entry)
	legacyWant, _, err := shared.RenderSubscription("surge", []shared.SubscriptionItem{expectedItem})
	if err != nil {
		t.Fatal(err)
	}
	if string(legacyActual) != string(legacyWant) {
		t.Fatalf("legacy route output diverged:\ngot:  %q\nwant: %q", string(legacyActual), string(legacyWant))
	}
}

func strconvItoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestRouteClientAddressValidation(t *testing.T) {
	l := newRouteLab(t)
	p := l.p

	// Invalid mode → 400.
	code, out := l.route(map[string]any{
		"name": "bad-mode", "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true,
		"clientAddressMode": "bogus",
	})
	if code != http.StatusBadRequest || out["error"] != "客户端连接地址类型无效" {
		t.Fatalf("bad mode: %d %v", code, out)
	}

	// Entry currently has domain + ipv4, no ipv6 → ipv6 mode must fail with clear message.
	code, out = l.route(map[string]any{
		"name": "no-v6", "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true,
		"clientAddressMode": "ipv6",
	})
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "没有填写 IPv6 地址") {
		t.Fatalf("missing ipv6: %d %v", code, out)
	}

	// Clear domain and ipv4? Test domain missing on another entry server.
	entryNoDomain, _ := p.enrollAs("entry-v6only", []string{"entry"}, map[string]any{"ipv6": "2001:db8::2"})
	code, out = l.route(map[string]any{
		"name": "no-v4", "entryServerId": entryNoDomain, "nodeId": l.nodeID, "enabled": true,
		"clientAddressMode": "ipv4",
	})
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "没有填写 IPv4 地址") {
		t.Fatalf("missing ipv4: %d %v", code, out)
	}
	code, out = l.route(map[string]any{
		"name": "no-domain", "entryServerId": entryNoDomain, "nodeId": l.nodeID, "enabled": true,
		"clientAddressMode": "domain",
	})
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "没有填写域名") {
		t.Fatalf("missing domain: %d %v", code, out)
	}

	// Custom rejection cases.
	badCustom := []struct {
		addr        string
		wantContain string
	}{
		{"[2001:db8::1]", "直接填写 2001:db8::1，不要加方括号"},
		{"[2001:db8::1]:443", "方括号"},
		{"v6.example.com:443", "端口"},
		{"1.2.3.4:443", "端口"},
		{"https://x", "协议"},
		{strings.Repeat("a", 254), "253"},
		{"", "请填写"},
	}
	for _, tc := range badCustom {
		code, out := l.route(map[string]any{
			"name": "bad-custom", "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true,
			"clientAddressMode": "custom", "clientAddress": tc.addr,
		})
		if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), tc.wantContain) {
			t.Fatalf("custom %q: got %d %v, want 400 containing %q", tc.addr, code, out, tc.wantContain)
		}
	}

	// Custom accepted cases (including 2001:db8::1:443 which is a valid IPv6 address).
	goodCustom := []struct {
		in   string
		want string
	}{
		{"v6.example.com", "v6.example.com"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:DB8:0::1", "2001:db8::1"},
		{"2001:db8::1:443", "2001:db8::1:443"},
	}
	for i, tc := range goodCustom {
		code, out := l.route(map[string]any{
			"name": "good-custom-" + strconvItoa(i), "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true,
			"clientAddressMode": "custom", "clientAddress": tc.in,
		})
		if code != http.StatusCreated {
			t.Fatalf("custom %q: got %d %v", tc.in, code, out)
		}
		if out["clientAddress"] != tc.want {
			t.Fatalf("custom %q saved as %v, want %q", tc.in, out["clientAddress"], tc.want)
		}
	}
}

func TestRouteClientAddressClearedEntryIPv6BecomesPendingNoFallback(t *testing.T) {
	l := newRouteLab(t)
	p := l.p
	entry, _ := p.store.Server(l.entry)
	entry.IPv6 = "2001:db8::1"
	if err := p.store.PutServer(entry); err != nil {
		t.Fatal(err)
	}
	code, out := l.route(map[string]any{
		"name": "v6-only-route", "entryServerId": l.entry, "nodeId": l.nodeID, "enabled": true,
		"clientAddressMode": "ipv6",
	})
	if code != http.StatusCreated {
		t.Fatalf("route: %d %v", code, out)
	}
	rtID := out["id"].(string)
	code, subOut, _ := p.do("POST", "/api/subscriptions", map[string]any{
		"name": "sub-v6", "format": "surge", "routeIds": []string{rtID}, "enabled": true,
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("sub: %d %v", code, subOut)
	}
	l.applyAll()

	// Simulate entry server later clearing IPv6 (e.g. out-of-band / sync).
	entry, _ = p.store.Server(l.entry)
	entry.IPv6 = ""
	if err := p.store.PutServer(entry); err != nil {
		t.Fatal(err)
	}

	// Route list must mark it pending with reason, never silently healthy.
	code, routesRes, _ := p.do("GET", "/api/routes?limit=100", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/routes: %d %v", code, routesRes)
	}
	itemsRaw := routesRes["items"].([]any)
	if len(itemsRaw) != 1 {
		t.Fatalf("routes = %v, want 1 route", itemsRaw)
	}
	rtObj := itemsRaw[0].(map[string]any)
	if rtObj["status"] != "pending" {
		t.Fatalf("route status = %v, want pending", rtObj["status"])
	}
	if errText, _ := rtObj["error"].(string); !strings.Contains(errText, "没有填写 IPv6 地址") {
		t.Fatalf("route error = %q, want missing IPv6 explanation", errText)
	}

	// Subscription must NOT silently fall back to IPv4!
	subs, _ := p.store.Subscriptions()
	items, _, pending, err := p.app.subscriptionItems(subs[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 || len(pending) != 1 || pending[0] != rtID {
		t.Fatalf("expected route to be pending (no IPv4 fallback), got items=%d pending=%v", len(items), pending)
	}
}
