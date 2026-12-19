package subconv

import (
	"mui/internal/shared"
	"strings"
	"testing"
)

func TestSurgeProfileSkipsNodesNamedLikeGroups(t *testing.T) {
	if _, _, err := RenderSurgeProfile(nil, "https://mui.example.test/s/x?profile=1", ""); err == nil {
		t.Fatal("an empty profile would silently route everything directly")
	}
	node := func(name string) shared.SubscriptionItem {
		return shared.SubscriptionItem{
			Node:     shared.Node{Name: name, Protocol: "ss", Method: "aes-256-gcm", Port: 8388, Enabled: true, Status: "active"},
			Server:   shared.Server{IPv4: "198.51.100.9"},
			Password: "secret",
		}
	}
	body, excluded, err := RenderSurgeProfile([]shared.SubscriptionItem{node("自动选择"), node("DIRECT"), node("东京")}, "https://mui.example.test/s/x?profile=1", "")
	wantProxy := "东京 = ss, 198.51.100.9, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true"
	if err != nil || len(excluded) != 2 || strings.Contains(string(body), "自动选择 = ss") || !strings.Contains(string(body), "自动选择 = url-test, 东京, interval") || !strings.Contains(string(body), wantProxy) {
		t.Fatal("a node named like a group or built-in policy must be left out and SS must enable udp-relay", err, excluded, string(body))
	}
}

func TestDefaultSurgeProfileTemplateIsValid(t *testing.T) {
	if _, err := ValidateSurgeProfileTemplate(DefaultSurgeProfileTemplate); err != nil {
		t.Fatal(err)
	}
}

func TestSurgeProfileLiteralPlaceholders(t *testing.T) {
	item := shared.SubscriptionItem{
		Node:     shared.Node{Name: "test{{PROXIES}}", Protocol: "ss", Method: "aes-256-gcm", Port: 8388, Enabled: true, Status: "active"},
		Server:   shared.Server{IPv4: "198.51.100.9"},
		Password: "pass{{PROXY_NAMES}}{{PROXIES}}word",
	}
	body, _, err := RenderSurgeProfile([]shared.SubscriptionItem{item}, "https://example.test/s/test", "")
	if err != nil || !strings.Contains(string(body), "password="+item.Password+",") || !strings.Contains(string(body), "url-test, "+item.Node.Name+",") {
		t.Fatal(err, string(body))
	}
}
