package subconv

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var allSupported = caps{
	SSAEAD: supported, SS2022: supported, SS2022MultiUser: supported, SS2022ChaCha: supported,
	SOCKS5: supported, AnyTLS: supported, SnellV5: untested, SnellV6: untested,
}

func capsNodes() []ProxyNode {
	return []ProxyNode{
		{Name: "aead", Type: "ss", Active: true, Server: "203.0.113.1", Port: 8388, Password: "p", SS: SSOptions{Method: "aes-256-gcm"}},
		{Name: "2022", Type: "ss", Active: true, Server: "203.0.113.2", Port: 8389, Password: "psk==", SS: SSOptions{Method: "2022-blake3-aes-128-gcm"}},
		{Name: "2022 multi", Type: "ss", Active: true, Server: "2001:db8::3", Port: 8390, Password: "psk==:user==", SS: SSOptions{Method: "2022-blake3-aes-256-gcm", MultiUser: true}},
		{Name: "2022 chacha", Type: "ss", Active: true, Server: "203.0.113.4", Port: 8391, Password: "psk==", SS: SSOptions{Method: "2022-blake3-chacha20-poly1305"}},
		{Name: "socks", Type: "socks5", Active: true, Server: "203.0.113.5", Port: 1080, Username: "u", Password: "p"},
		{Name: "anytls", Type: "anytls", Active: true, Server: "203.0.113.6", Port: 443, Password: "p", TLS: TLSOptions{SNI: "tls.example.com"}},
	}
}

// Every capability switch that is off today must already produce a line once
// switched on, so turning it on after a client test is a one-word change.
func TestEncodersWithEverySwitchOn(t *testing.T) {
	nodes := capsNodes()
	for _, r := range []Renderer{
		clashRenderer{format: "mihomo", client: "Mihomo", caps: allSupported},
		clashRenderer{format: "stash", client: "Stash", caps: allSupported},
		uriRenderer{caps: allSupported},
		loonRenderer{caps: allSupported},
	} {
		for _, p := range nodes {
			if err := r.Check(p); err != nil {
				t.Fatalf("%s rejected %s with every switch on: %v", r.Format(), p.Name, err)
			}
		}
		body, err := r.Encode(nodes)
		if err != nil {
			t.Fatal(err)
		}
		if r.Format() == "uri" {
			continue
		}
		if r.Format() == "loon" {
			if got := strings.Count(string(body), "\n"); got != len(nodes) {
				t.Fatalf("loon wrote %d lines for %d nodes:\n%s", got, len(nodes), body)
			}
			continue
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Proxies) != len(nodes) {
			t.Fatalf("%s YAML did not round-trip: %v\n%s", r.Format(), err, body)
		}
	}
	q := quanXRenderer{caps: allSupported}
	body, _ := q.Encode(nodes)
	if got := strings.Count(string(body), "\n"); got != 5 {
		t.Fatalf("quanx wrote %d lines, want 5 (AnyTLS has no Quantumult X encoder):\n%s", got, body)
	}
}

// Names and passwords with YAML syntax stay data.
func TestClashYAMLEscapes(t *testing.T) {
	nodes := []ProxyNode{
		{Name: "no", Type: "ss", Active: true, Server: "2001:db8::1", Port: 1, Password: "a: b\n- c #d", SS: SSOptions{Method: "aes-256-gcm"}},
		{Name: "{x}: [y] 'z' \"q\" &a *b !t", Type: "socks5", Active: true, Server: "h", Port: 2, Username: "true", Password: "010"},
	}
	body, err := clashRenderer{format: "mihomo", client: "Mihomo", caps: mihomoCaps}.Encode(nodes)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []struct {
			Name, Server, Username, Password string
			UDP                              bool
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Proxies) != 2 || doc.Proxies[0].Name != "no" || doc.Proxies[0].Password != nodes[0].Password || doc.Proxies[0].Server != "2001:db8::1" ||
		doc.Proxies[1].Name != nodes[1].Name || doc.Proxies[1].Username != "true" || doc.Proxies[1].Password != "010" || doc.Proxies[1].UDP {
		t.Fatalf("YAML changed a value:\n%s\n%+v", body, doc.Proxies)
	}
}

func TestLookupAliases(t *testing.T) {
	for alias, want := range map[string]string{"clash": "mihomo", "clash-meta": "mihomo", "singbox": "sing-box", "shadowrocket": "uri", "qx": "quanx", "quantumultx": "quanx", "stash": "stash"} {
		if r, ok := Lookup(alias); !ok || r.Format() != want {
			t.Fatalf("%s should resolve to %s", alias, want)
		}
	}
	for _, f := range Formats() {
		if r, ok := Lookup(f); !ok || r.Format() != f {
			t.Fatalf("format %s is not registered", f)
		}
	}
	if _, ok := Lookup("Surge"); ok {
		t.Fatal("targets are case-sensitive")
	}
}
