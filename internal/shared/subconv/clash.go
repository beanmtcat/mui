package subconv

import (
	"bytes"

	"gopkg.in/yaml.v3"
)

// clashRenderer emits a Clash-family "proxies:" list, used by Mihomo (and
// its GUIs) through proxy-providers or as a profile, and by Stash.
type clashRenderer struct {
	format, client string
	caps           caps
}

func (r clashRenderer) Format() string { return r.format }

func (r clashRenderer) Check(p ProxyNode) error { return r.caps.check(r.client, p) }

type clashProxy struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Server   string `yaml:"server"`
	Port     int    `yaml:"port"`
	Cipher   string `yaml:"cipher,omitempty"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password"`
	SNI      string `yaml:"sni,omitempty"`
	UDP      bool   `yaml:"udp"`
}

func (r clashRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(map[string]any{"proxies": clashProxies(nodes)}); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func clashProxies(nodes []ProxyNode) []clashProxy {
	proxies := make([]clashProxy, 0, len(nodes))
	for _, p := range nodes {
		out := clashProxy{Name: p.Name, Server: p.Server, Port: p.Port, Password: p.Password}
		switch p.Type {
		case "ss":
			out.Type, out.Cipher, out.UDP = "ss", p.SS.Method, true
		case "socks5":
			// Nodes and route forwarding only open TCP for SOCKS5.
			out.Type, out.Username, out.UDP = "socks5", p.Username, false
		case "anytls":
			// AnyTLS carries UDP over TCP; certificate checks stay on.
			out.Type, out.SNI, out.UDP = "anytls", p.TLS.SNI, true
		default:
			continue
		}
		proxies = append(proxies, out)
	}
	return proxies
}
