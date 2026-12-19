package subconv

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"mui/internal/shared"
)

func ssItem(name string) shared.SubscriptionItem {
	return shared.SubscriptionItem{
		Node:     shared.Node{Name: name, Protocol: "ss", Method: "aes-256-gcm", Port: 8388, Enabled: true, Status: "active"},
		Server:   shared.Server{IPv4: "198.51.100.9"},
		Password: "secret",
	}
}

type mihomoDoc struct {
	Proxies []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
	Groups []struct {
		Name    string   `yaml:"name"`
		Proxies []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

// Every policy a group refers to must exist, or Mihomo refuses the profile.
func TestMihomoProfileReferencesResolve(t *testing.T) {
	if _, err := ValidateMihomoProfileTemplate(DefaultMihomoProfileTemplate); err != nil {
		t.Fatal(err)
	}
	items := []shared.SubscriptionItem{ssItem("no"), ssItem("true"), ssItem("010"), ssItem("名字: 冒号 #井号"), ssItem("自动选择")}
	body, excluded, err := RenderMihomoProfile(items, "")
	if err != nil || len(excluded) != 1 || !strings.HasPrefix(excluded[0], "自动选择: ") {
		t.Fatalf("render: %v %v", err, excluded)
	}
	var doc mihomoDoc
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, name := range mihomoBuiltinPolicies {
		known[name] = true
	}
	var names []string
	for _, p := range doc.Proxies {
		known[p.Name] = true
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"no", "true", "010", "名字: 冒号 #井号"}) {
		t.Fatalf("node names changed: %q", names)
	}
	for _, g := range doc.Groups {
		known[g.Name] = true
	}
	for _, g := range doc.Groups {
		for _, ref := range g.Proxies {
			if !known[ref] {
				t.Fatalf("group %s refers to unknown %q", g.Name, ref)
			}
			if ref == mihomoProxyNames {
				t.Fatal("placeholder left in output")
			}
		}
	}
	if doc.Groups[1].Name != "自动选择" || !slices.Equal(doc.Groups[1].Proxies, names) {
		t.Fatalf("url-test group: %+v", doc.Groups[1])
	}
	if last := doc.Rules[len(doc.Rules)-1]; last != "MATCH,漏网之鱼" {
		t.Fatalf("last rule %q", last)
	}
	if strings.Index(string(body), "\nproxies:") > strings.Index(string(body), "\nproxy-groups:") {
		t.Fatal("proxies should come before proxy-groups")
	}
}

func TestMihomoTemplateValidation(t *testing.T) {
	group := "proxy-groups:\n  - name: P\n    type: select\n    proxies: [\"{{PROXY_NAMES}}\"]\n"
	for template, want := range map[string]string{
		group + "rules: [\"MATCH,P\"]\n\"rules\": []\n":                      "重复",
		group + "dns: {enable: true, enable: false}\nrules: [\"MATCH,P\"]\n": "重复",
		group + "rules: [\"MATCH,P\"]\n---\nmode: global\n":                  "一份 YAML 文档",
		"a: [":                       "不是有效的 YAML",
		"- a\n- b\n":                 "必须是 YAML 键值对配置",
		"":                           "必须是 YAML 键值对配置",
		"rules:\n  - MATCH,DIRECT\n": "{{PROXY_NAMES}}",
		"proxy-groups:\n  - name: P\n    type: select\n    proxies: [{{PROXY_NAMES}}]\nrules:\n  - MATCH,P\n": "{{PROXY_NAMES}}",
		"proxies:\n  - {name: x, type: ss}\n" + group + "rules:\n  - MATCH,P\n":                               "proxies 由订阅生成",
		group + "rules:\n  - GEOIP,CN,DIRECT\n":                                                               "MATCH",
		group:                                                                                                 "MATCH",
		group + "rules:\n  - MATCH,P\n" + strings.Repeat("#", 64<<10):                                         "64 KiB",
		group + "rules:\n  - MATCH,P\n\x00":                                                                   "无效字符",
	} {
		if _, _, err := RenderMihomoProfile(nil, template); template != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("render %.40q: got %v, want %q", template, err, want)
		}
		if _, err := ValidateMihomoProfileTemplate(template); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("template %.40q: got %v, want %q", template, err, want)
		}
	}
	got, err := ValidateMihomoProfileTemplate(strings.ReplaceAll(group+"rules:\n  - match,P\n", "\n", "\r\n"))
	if err != nil || strings.Contains(got, "\r") {
		t.Fatalf("CRLF template: %q %v", got, err)
	}
	if _, err := ValidateMihomoProfileTemplate(group + "proxies:\nrules:\n  - MATCH,P\n"); err != nil {
		t.Fatalf("an empty proxies key is allowed: %v", err)
	}
}
