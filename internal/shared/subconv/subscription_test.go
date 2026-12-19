package subconv

import (
	"encoding/base64"
	"encoding/json"
	"mui/internal/shared"
	"net/url"
	"strings"
	"testing"
)

func TestV2rayNSubscription(t *testing.T) {
	items := []shared.SubscriptionItem{}
	for i, method := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		items = append(items, shared.SubscriptionItem{
			Node:   shared.Node{ID: "123456789", Name: "香港 SS + " + string(rune('A'+i)), Protocol: "ss", Method: method, Port: 54321, Enabled: true, Status: "active"},
			Server: shared.Server{IPv6: "2001:db8::1"}, Password: "server+/==:user+/==",
		})
	}
	items = append(items, shared.SubscriptionItem{
		Node:   shared.Node{ID: "anytls123", Name: "AnyTLS 空格 + #", Protocol: "anytls", Port: 54443, TLSName: "tls.example.com", PublishAddress: "entry.example.com", Enabled: true, Status: "active"},
		Server: shared.Server{IPv4: "192.0.2.1"}, Password: "pass word+/@:#?%2F",
	})
	items = append(items,
		shared.SubscriptionItem{Node: shared.Node{Name: "Snell", Protocol: "snell", Enabled: true, Status: "active"}},
		shared.SubscriptionItem{Node: shared.Node{Name: "Pending", Protocol: "ss", Enabled: true, Status: "pending"}},
		shared.SubscriptionItem{Node: shared.Node{Name: "Disabled", Protocol: "ss", Status: "active"}},
		shared.SubscriptionItem{Node: shared.Node{Name: "No address", Protocol: "anytls", Enabled: true, Status: "active"}},
	)
	raw, excluded, err := Render("v2rayn", items)
	if err != nil || len(excluded) != 4 {
		t.Fatalf("render: %v %v", err, excluded)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(decoded), "\n")
	if len(lines) != 4 {
		t.Fatalf("wanted four supported nodes: %s", decoded)
	}
	for i, line := range lines {
		u, err := url.Parse(line)
		if err != nil {
			t.Fatal(err)
		}
		if u.Fragment != items[i].Node.Name {
			t.Fatalf("node name did not survive URI escaping: %s", line)
		}
		if i < 3 {
			credentials, err := base64.RawURLEncoding.DecodeString(u.User.Username())
			if err != nil || string(credentials) != items[i].Node.Method+":"+items[i].Password || u.Scheme != "ss" || u.Host != "[2001:db8::1]:54321" {
				t.Fatalf("SS multi-user key or IPv6 was lost: %s (%v)", line, err)
			}
		} else if u.Scheme != "anytls" || u.User.Username() != items[i].Password || u.Host != "entry.example.com:54443" || u.Query().Get("sni") != "tls.example.com" || u.Query().Get("insecure") != "" {
			t.Fatalf("AnyTLS password, route address or TLS settings were lost: %s", line)
		}
	}
}

func TestShareURIPercentEscapes(t *testing.T) {
	item := shared.SubscriptionItem{
		Node:   shared.Node{Name: "空格 + #", Protocol: "anytls", Port: 443, TLSName: "tls.example.com"},
		Server: shared.Server{IPv4: "192.0.2.1"}, Password: "space +%2F:@/?#",
	}
	raw, err := ShareURI(item)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != item.Node.Name || u.User.Username() != item.Password || strings.Contains(raw, "space+") || strings.Contains(raw, "#%E7%A9%BA%E6%A0%BC+") {
		t.Fatalf("share URI corrupted a password or name: %s (%v)", raw, err)
	}
}

func TestSnellSubscription(t *testing.T) {
	item := shared.SubscriptionItem{Node: shared.Node{ID: "12345678", Name: "Snell", Protocol: "snell", Port: 1234, Obfs: "http", Enabled: true, Status: "active"}, Server: shared.Server{IPv4: "203.0.113.3"}, Password: "secret-key"}
	raw, excluded, err := Render("sing-box", []shared.SubscriptionItem{item})
	if err != nil || len(excluded) > 0 {
		t.Fatalf("render: %v %v", err, excluded)
	}
	var doc map[string][]map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := doc["outbounds"][0]
	if out["version"] != float64(4) || out["obfs_mode"] != "http" {
		t.Fatalf("unexpected Snell outbound: %#v", out)
	}
}

func TestSnellShadowTLSSubscriptions(t *testing.T) {
	item := shared.SubscriptionItem{Node: shared.Node{ID: "shadow123", Name: "Snell TLS", Protocol: "snell", Port: 54321, ShadowTLSHost: "www.example.com", Enabled: true, Status: "active"}, Server: shared.Server{IPv4: "203.0.113.3"}, Password: "snell-secret", ShadowTLSPassword: "outer-secret"}
	raw, excluded, err := Render("sing-box", []shared.SubscriptionItem{item})
	if err != nil || len(excluded) != 0 {
		t.Fatalf("sing-box render: %v %v", err, excluded)
	}
	var doc map[string][]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc["outbounds"]) != 2 {
		t.Fatalf("missing ShadowTLS outbound: %s", raw)
	}
	snell, outer := doc["outbounds"][0], doc["outbounds"][1]
	if snell["type"] != "snell" || snell["detour"] != outer["tag"] || outer["type"] != "shadowtls" || outer["version"] != float64(3) || outer["password"] != "outer-secret" || outer["tls"].(map[string]any)["server_name"] != "www.example.com" {
		t.Fatalf("invalid outbound chain: %s", raw)
	}
}

func TestSurgeUDPRelayByProtocol(t *testing.T) {
	cases := []struct {
		name string
		item shared.SubscriptionItem
		want string
	}{
		{
			name: "ss_direct_aead",
			item: shared.SubscriptionItem{
				Node:     shared.Node{ID: "ss1", Name: "香港 SS", Protocol: "ss", Method: "aes-256-gcm", Port: 50001, Enabled: true, Status: "active"},
				Server:   shared.Server{IPv4: "203.0.113.10"},
				Password: "ss-password",
			},
			want: "香港 SS = ss, 203.0.113.10, 50001, encrypt-method=aes-256-gcm, password=ss-password, udp-relay=true",
		},
		{
			name: "ss_route_2022",
			item: shared.SubscriptionItem{
				Node:     shared.Node{ID: "ss2", Name: "日本 SS 链路", Protocol: "ss", Method: "2022-blake3-aes-128-gcm", Port: 50002, PublishAddress: "entry.example.net", Enabled: true, Status: "active"},
				Server:   shared.Server{IPv4: "203.0.113.11"},
				Password: "serverKey==:userKey==",
			},
			want: "日本 SS 链路 = ss, entry.example.net, 50002, encrypt-method=2022-blake3-aes-128-gcm, password=serverKey==:userKey==, udp-relay=true",
		},
		{
			name: "socks5_no_udp_relay",
			item: shared.SubscriptionItem{
				Node:     shared.Node{ID: "s5", Name: "SOCKS5", Protocol: "socks5", Port: 50003, Username: "alice", Enabled: true, Status: "active"},
				Server:   shared.Server{IPv4: "203.0.113.12"},
				Password: "socks-password",
			},
			want: "SOCKS5 = socks5, 203.0.113.12, 50003, username=alice, password=socks-password",
		},
		{
			name: "anytls_automatic_uot",
			item: shared.SubscriptionItem{
				Node:     shared.Node{ID: "at1", Name: "AnyTLS", Protocol: "anytls", Port: 50004, TLSName: "tls.example.com", Enabled: true, Status: "active"},
				Server:   shared.Server{IPv4: "203.0.113.13"},
				Password: "anytls-password",
			},
			want: "AnyTLS = anytls, 203.0.113.13, 50004, password=anytls-password, sni=tls.example.com",
		},
		{
			name: "snell_v5_shadowtls_automatic_udp",
			item: shared.SubscriptionItem{
				Node:              shared.Node{ID: "sn5", Name: "Snell v5 TLS", Protocol: "snell", SnellVersion: 5, Port: 50005, Obfs: "http", ShadowTLSHost: "www.apple.com", Enabled: true, Status: "active"},
				Server:            shared.Server{IPv4: "203.0.113.14"},
				Password:          "snell-psk-1234",
				ShadowTLSPassword: "stls-password-1",
			},
			want: "Snell v5 TLS = snell, 203.0.113.14, 50005, psk=snell-psk-1234, version=5, obfs=http, shadow-tls-password=stls-password-1, shadow-tls-sni=www.apple.com, shadow-tls-version=3",
		},
		{
			name: "snell_v6_shadowtls_automatic_udp",
			item: shared.SubscriptionItem{
				Node:              shared.Node{ID: "sn6", Name: "Snell v6 TLS", Protocol: "snell", SnellVersion: 6, Port: 50006, ShadowTLSHost: "www.apple.com", Enabled: true, Status: "active"},
				Server:            shared.Server{IPv4: "203.0.113.15"},
				Password:          "snell-v6-psk-1234",
				ShadowTLSPassword: "stls-password-2",
			},
			want: "Snell v6 TLS = snell, 203.0.113.15, 50006, psk=snell-v6-psk-1234, version=6, shadow-tls-password=stls-password-2, shadow-tls-sni=www.apple.com, shadow-tls-version=3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, excluded, err := Render("surge", []shared.SubscriptionItem{tc.item})
			if err != nil || len(excluded) != 0 {
				t.Fatalf("render surge: err=%v excluded=%v", err, excluded)
			}
			want := "[Proxy]\n" + tc.want + "\n"
			if string(raw) != want {
				t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
			}
		})
	}
}

func TestShadowTLSTagsAreLocalAndUnique(t *testing.T) {
	snell := shared.SubscriptionItem{Node: shared.Node{ID: "internal-node-id", Name: "A", Protocol: "snell", Port: 443, PublishAddress: "edge.example.test", ShadowTLSHost: "tls.example.test", Enabled: true, Status: "active"}, Server: shared.Server{ID: "internal-server-id", IPv4: "192.0.2.44"}, Password: "test-password", ShadowTLSPassword: "test-outer"}
	other := snell
	other.Node.Name = "shadowtls-A"
	other.Node.Protocol = "ss"
	other.Node.Method = "aes-256-gcm"
	items := []shared.SubscriptionItem{snell, other}
	for _, format := range Formats() {
		raw, _, err := Render(format, items)
		if err != nil {
			t.Fatal(err)
		}
		if format == "uri" || format == "v2rayn" {
			raw, err = base64.StdEncoding.DecodeString(string(raw))
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, private := range []string{snell.Node.ID, snell.Server.ID, snell.Server.IPv4} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("%s contains %s", format, private)
			}
		}
		if format == "sing-box" {
			var doc struct {
				Outbounds []struct{ Tag, Detour string }
			}
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Outbounds) != 3 || doc.Outbounds[0].Detour != doc.Outbounds[1].Tag || doc.Outbounds[1].Tag == doc.Outbounds[2].Tag {
				t.Fatalf("bad detour: %s", raw)
			}
		}
	}
}

func TestSingBoxUniqueTagsAndDetours(t *testing.T) {
	var nodes []ProxyNode
	for _, name := range []string{"A", "A", "A-2", "shadowtls-A"} {
		p := ProxyNode{Name: name, Type: "snell", Server: "example.test", Port: 1234}
		p.ShadowTLS.SNI, p.ShadowTLS.Password = "example.test", "secret"
		nodes = append(nodes, p)
	}
	raw, err := (singBoxRenderer{}).Encode(nodes)
	var config struct {
		Outbounds []struct{ Tag, Type, Detour string }
	}
	if err != nil || json.Unmarshal(raw, &config) != nil || len(config.Outbounds) != 8 {
		t.Fatal(err, string(raw))
	}
	seen := map[string]bool{}
	for _, out := range config.Outbounds {
		if seen[out.Tag] || out.Tag == "" {
			t.Fatal("invalid tag", out.Tag)
		}
		seen[out.Tag] = true
	}
	for i, tag := range []string{"A", "A-3", "A-2", "shadowtls-A"} {
		main, shadow := config.Outbounds[2*i], config.Outbounds[2*i+1]
		if main.Tag != tag || main.Detour != shadow.Tag || shadow.Type != "shadowtls" {
			t.Fatal(main, shadow)
		}
	}
}
