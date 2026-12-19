package subconv_test

import (
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mui/internal/shared"
	"mui/internal/shared/subconv"
)

// Golden files pin the exact bytes of every existing subscription format so
// the renderer refactor cannot change what clients download. Regenerate only
// for an intended output change: go test ./internal/shared/subconv -run Golden -update
var updateGolden = flag.Bool("update", false, "rewrite subscription golden files")

const goldenDir = "testdata"

func goldenItems() []shared.SubscriptionItem {
	active := func(n shared.Node) shared.Node { n.Enabled, n.Status = true, "active"; return n }
	return []shared.SubscriptionItem{
		// Shadowsocks
		{Node: active(shared.Node{ID: "ss-aead", Name: "香港 SS AEAD", Protocol: "ss", Method: "aes-256-gcm", Port: 8388}), Server: shared.Server{Domain: "hk.example.com", IPv4: "203.0.113.1"}, Password: "legacy-password"},
		{Node: active(shared.Node{ID: "ss-chacha", Name: "SS chacha20", Protocol: "ss", Method: "chacha20-ietf-poly1305", Port: 8389}), Server: shared.Server{IPv4: "203.0.113.2"}, Password: "chacha-password"},
		{Node: active(shared.Node{ID: "ss-2022", Name: "日本 SS 2022 多用户", Protocol: "ss", Method: "2022-blake3-aes-128-gcm", Port: 50002, PublishAddress: "entry.example.net"}), Server: shared.Server{IPv4: "203.0.113.3"}, Password: "c2VydmVyS2V5MTIzNDU2Nw==:dXNlcktleTEyMzQ1Njc4OQ=="},
		{Node: active(shared.Node{ID: "ss-2022-256", Name: "SS 2022 256 IPv6", Protocol: "ss", Method: "2022-blake3-aes-256-gcm", Port: 50003}), Server: shared.Server{IPv6: "2001:db8::3"}, Password: "server+/==:user+/=="},
		{Node: active(shared.Node{ID: "ss-2022-chacha", Name: "SS 2022 chacha", Protocol: "ss", Method: "2022-blake3-chacha20-poly1305", Port: 50004}), Server: shared.Server{IPv4: "203.0.113.4"}, Password: "serverKey:userKey"},
		// Snell
		{Node: active(shared.Node{ID: "snell-v5-stls", Name: "Snell v5 TLS", Protocol: "snell", SnellVersion: 5, Port: 50005, Obfs: "http", ShadowTLSHost: "www.apple.com"}), Server: shared.Server{IPv4: "203.0.113.5"}, Password: "snell-psk-1234", ShadowTLSPassword: "stls-password-1"},
		{Node: active(shared.Node{ID: "snell-v6-stls", Name: "Snell v6 TLS", Protocol: "snell", SnellVersion: 6, Port: 50006, ShadowTLSHost: "www.apple.com"}), Server: shared.Server{IPv4: "203.0.113.6"}, Password: "snell-v6-psk-1234", ShadowTLSPassword: "stls-password-2"},
		{Node: active(shared.Node{ID: "snell-legacy", Name: "Snell 旧 Agent", Protocol: "snell", Port: 50007, Obfs: "tls", ShadowTLSHost: "www.example.com"}), Server: shared.Server{IPv4: "203.0.113.7"}, Password: "snell-psk-legacy", ShadowTLSPassword: "stls-password-3", UserKey: "per-user-key"},
		{Node: active(shared.Node{ID: "snell-userkey", Name: "Snell userkey 无 ShadowTLS", Protocol: "snell", Port: 50008, Obfs: "none"}), Server: shared.Server{IPv4: "203.0.113.8"}, Password: "snell-psk-2", UserKey: "user-key-2"},
		{Node: active(shared.Node{ID: "snell-single", Name: "Snell 单用户", Protocol: "snell", SnellVersion: 5, Port: 50009, SingleUser: true}), Server: shared.Server{IPv4: "203.0.113.9"}, Password: "snell-single-psk"},
		{Node: active(shared.Node{ID: "snell-managed", Name: "Snell 托管无 ShadowTLS", Protocol: "snell", SnellVersion: 6, Port: 50010}), Server: shared.Server{IPv4: "203.0.113.10"}, Password: "snell-managed-psk"},
		{Node: active(shared.Node{ID: "snell-nopass", Name: "Snell 缺 ShadowTLS 密码", Protocol: "snell", Port: 50011, ShadowTLSHost: "www.example.com"}), Server: shared.Server{IPv4: "203.0.113.11"}, Password: "snell-psk-3"},
		// AnyTLS
		{Node: active(shared.Node{ID: "anytls", Name: "AnyTLS 空格 + #", Protocol: "anytls", Port: 54443, TLSName: "tls.example.com", PublishAddress: "entry.example.com"}), Server: shared.Server{IPv4: "203.0.113.12"}, Password: "pass word+/@:#?%2F"},
		{Node: active(shared.Node{ID: "anytls-nosni", Name: "AnyTLS 无 SNI", Protocol: "anytls", Port: 54444}), Server: shared.Server{IPv4: "203.0.113.13"}, Password: "anytls-password"},
		{Node: active(shared.Node{ID: "anytls-badsni", Name: "AnyTLS 坏 SNI", Protocol: "anytls", Port: 54445, TLSName: "example.com,skip-cert-verify=true"}), Server: shared.Server{IPv4: "203.0.113.14"}, Password: "anytls-password"},
		// SOCKS5
		{Node: active(shared.Node{ID: "socks-node-user", Name: "SOCKS5 节点用户", Protocol: "socks5", Port: 1080, Username: "node-user"}), Server: shared.Server{IPv4: "203.0.113.15"}, Password: "socks-password"},
		{Node: active(shared.Node{ID: "socks-sub-user", Name: "SOCKS5 订阅用户", Protocol: "socks5", Port: 1081, Username: "node-user"}), Server: shared.Server{IPv6: "2001:db8::16"}, Username: "sub-user", Password: "sub-password"},
		// Skipped for every format
		{Node: shared.Node{ID: "disabled", Name: "已停用", Protocol: "ss", Method: "aes-256-gcm", Port: 1, Status: "active"}, Server: shared.Server{IPv4: "203.0.113.17"}, Password: "x"},
		{Node: shared.Node{ID: "pending", Name: "待生效", Protocol: "ss", Method: "aes-256-gcm", Port: 2, Enabled: true, Status: "pending"}, Server: shared.Server{IPv4: "203.0.113.18"}, Password: "x"},
		{Node: active(shared.Node{ID: "noaddr", Name: "无地址", Protocol: "ss", Method: "aes-256-gcm", Port: 3}), Password: "x"},
		{Node: active(shared.Node{ID: "noaddr-snell", Name: "无地址 Snell", Protocol: "snell", Port: 4}), Password: "x"},
		{Node: active(shared.Node{ID: "vmess", Name: "VMess", Protocol: "vmess", Port: 5}), Server: shared.Server{IPv4: "203.0.113.19"}, Password: "x"},
		// Surge reserved characters
		{Node: active(shared.Node{ID: "badname", Name: "名称,逗号", Protocol: "ss", Method: "aes-256-gcm", Port: 6}), Server: shared.Server{IPv4: "203.0.113.20"}, Password: "x"},
		{Node: active(shared.Node{ID: "badpass", Name: "密码含逗号", Protocol: "ss", Method: "aes-256-gcm", Port: 7}), Server: shared.Server{IPv4: "203.0.113.21"}, Password: "a,b"},
		{Node: active(shared.Node{ID: "badstls", Name: "ShadowTLS 密码换行", Protocol: "snell", Port: 8, ShadowTLSHost: "www.example.com"}), Server: shared.Server{IPv4: "203.0.113.22"}, Password: "p", ShadowTLSPassword: "a\nb"},
	}
}

func goldenRecord(body []byte, excluded []string, err error) string {
	var b strings.Builder
	b.WriteString("### body\n")
	b.Write(body)
	b.WriteString("\n### excluded\n")
	for _, line := range excluded {
		b.WriteString(line + "\n")
	}
	b.WriteString("### error\n")
	if err != nil {
		b.WriteString(err.Error() + "\n")
	}
	return b.String()
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join(goldenDir, name+".golden")
	if *updateGolden {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Fatalf("%s changed:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

func TestSubscriptionGolden(t *testing.T) {
	items := goldenItems()
	for _, format := range []string{"sing-box", "surge", "v2rayn"} {
		t.Run(format, func(t *testing.T) {
			body, excluded, err := subconv.Render(format, items)
			got := goldenRecord(body, excluded, err)
			if format == "v2rayn" {
				decoded, derr := base64.StdEncoding.DecodeString(string(body))
				if derr != nil {
					t.Fatal(derr)
				}
				got += "### decoded\n" + string(decoded) + "\n"
			}
			checkGolden(t, format, got)
		})
	}
	// Formats added for ?target=; uri is Base64 like v2rayN. The extra
	// single-user SS 2022 nodes are left out of the original formats' files.
	items = append(items,
		shared.SubscriptionItem{Node: shared.Node{ID: "ss-2022-single", Name: "SS 2022 单用户", Protocol: "ss", Method: "2022-blake3-aes-256-gcm", Port: 50020, SingleUser: true, Enabled: true, Status: "active"}, Server: shared.Server{IPv4: "203.0.113.30"}, Password: "c2luZ2xlVXNlclBTSzEyMzQ1Njc4OTAxMjM0NTY3OA=="},
		shared.SubscriptionItem{Node: shared.Node{ID: "ss-2022-single-v6", Name: "SS 2022 单用户 IPv6", Protocol: "ss", Method: "2022-blake3-aes-128-gcm", Port: 50021, SingleUser: true, Enabled: true, Status: "active"}, Server: shared.Server{IPv6: "2001:db8::31"}, Password: "c2luZ2xlMTIzNDU2Nzg5MA=="},
	)
	for _, format := range []string{"uri", "mihomo", "stash", "quanx", "loon"} {
		t.Run(format, func(t *testing.T) {
			body, excluded, err := subconv.Render(format, items)
			got := goldenRecord(body, excluded, err)
			if format == "uri" {
				decoded, derr := base64.StdEncoding.DecodeString(string(body))
				if derr != nil {
					t.Fatal(derr)
				}
				got += "### decoded\n" + string(decoded) + "\n"
			}
			checkGolden(t, format, got)
		})
	}
	t.Run("unknown", func(t *testing.T) {
		body, excluded, err := subconv.Render("trojan", items)
		if body != nil || excluded != nil {
			t.Fatal("an unknown format must return nothing but the error")
		}
		checkGolden(t, "unknown", goldenRecord(body, excluded, err))
	})
}

func TestSurgeProfileGolden(t *testing.T) {
	items := goldenItems()
	const managed = "https://mui.example.test/s/TOKEN?profile=1"
	custom := "#!MANAGED-CONFIG https://old.example/ignored interval=1\r\n[General]\r\nloglevel = notify\r\n\r\n[Proxy]\r\n{{PROXIES}}\r\n\r\n[Proxy Group]\r\nProxy = select, {{PROXY_NAMES}}, DIRECT\r\n香港 SS AEAD = select, DIRECT\r\n\r\n[Rule]\r\nFINAL,Proxy\r\n"
	dup := append([]shared.SubscriptionItem{}, items[0], items[0])
	dup[1].Node.Name = "DIRECT"
	cases := []struct {
		name, template string
		items          []shared.SubscriptionItem
	}{
		{"surge-profile-default", "", items},
		{"surge-profile-custom", custom, items},
		{"surge-profile-builtin-name", "", dup},
		{"surge-profile-no-nodes", "", items[17:20]},
		{"surge-profile-bad-template", "[Proxy]\n{{PROXIES}}\n[Rule]\nDOMAIN,a.com,DIRECT\n", items},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, excluded, err := subconv.RenderSurgeProfile(tc.items, managed, tc.template)
			checkGolden(t, tc.name, goldenRecord(body, excluded, err))
		})
	}
}

func TestMihomoProfileGolden(t *testing.T) {
	items := goldenItems()
	custom := "# 自定义模板\r\nmode: rule\r\nproxies: []\r\nproxy-groups:\r\n  - name: Proxy # 主组\r\n    type: select\r\n    proxies: [\"{{PROXY_NAMES}}\", DIRECT]\r\n  - name: 香港 SS AEAD\r\n    type: select\r\n    proxies:\r\n      - DIRECT\r\nrules:\r\n  - DOMAIN-SUFFIX,example.com,Proxy\r\n  - MATCH,Proxy\r\n"
	dup := append([]shared.SubscriptionItem{}, items[0], items[0], items[1])
	dup[1].Node.Name = "DIRECT"
	dup[2].Node.Name = items[0].Node.Name
	cases := []struct {
		name, template string
		items          []shared.SubscriptionItem
	}{
		{"mihomo-profile-default", "", items},
		{"mihomo-profile-custom", custom, items},
		{"mihomo-profile-duplicate-names", "", dup},
		{"mihomo-profile-no-nodes", "", items[17:20]},
		{"mihomo-profile-bad-template", "proxy-groups:\n  - name: P\n    type: select\n    proxies: [\"{{PROXY_NAMES}}\"]\nrules:\n  - DOMAIN,a.com,DIRECT\n", items},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, excluded, err := subconv.RenderMihomoProfile(tc.items, tc.template)
			checkGolden(t, tc.name, goldenRecord(body, excluded, err))
		})
	}
}

func TestShareURIGolden(t *testing.T) {
	var b strings.Builder
	for _, item := range goldenItems() {
		uri, err := subconv.ShareURI(item)
		b.WriteString(item.Node.Name + "\t")
		if err != nil {
			b.WriteString("error: " + err.Error())
		} else {
			b.WriteString(uri)
		}
		b.WriteString("\n")
	}
	checkGolden(t, "share-uri", b.String())
}
