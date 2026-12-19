package subconv

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// uriRenderer emits a Base64 list of share URIs for Shadowrocket and other
// clients that import ss:// and socks:// links.
type uriRenderer struct{ caps caps }

func (uriRenderer) Format() string { return "uri" }

func (r uriRenderer) Check(p ProxyNode) error {
	if err := r.caps.check("Shadowrocket", p); err != nil {
		return err
	}
	_, err := shareURI(p)
	return err
}

func (uriRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	return v2rayNRenderer{}.Encode(nodes)
}

// quanXRenderer emits Quantumult X server_remote resource lines.
type quanXRenderer struct{ caps caps }

func (quanXRenderer) Format() string { return "quanx" }

func (r quanXRenderer) Check(p ProxyNode) error {
	if err := r.caps.check("Quantumult X", p); err != nil {
		return err
	}
	if strings.ContainsAny(p.Name, "=,\r\n") {
		return errors.New("名称包含 Quantumult X 保留字符")
	}
	if strings.ContainsAny(p.Username+p.Password, ",\r\n") {
		return errors.New("用户名或密码包含 Quantumult X 保留字符")
	}
	return nil
}

func (quanXRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	var lines []string
	for _, p := range nodes {
		host := net.JoinHostPort(p.Server, fmt.Sprint(p.Port))
		switch p.Type {
		case "ss":
			lines = append(lines, fmt.Sprintf("shadowsocks=%s, method=%s, password=%s, udp-relay=true, tag=%s", host, p.SS.Method, p.Password, p.Name))
		case "socks5":
			lines = append(lines, fmt.Sprintf("socks5=%s, username=%s, password=%s, tag=%s", host, p.Username, p.Password, p.Name))
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// loonRenderer emits Loon node lines for a node subscription.
type loonRenderer struct{ caps caps }

func (loonRenderer) Format() string { return "loon" }

func (r loonRenderer) Check(p ProxyNode) error {
	if err := r.caps.check("Loon", p); err != nil {
		return err
	}
	if strings.ContainsAny(p.Name, "=,\"\r\n") {
		return errors.New("名称包含 Loon 保留字符")
	}
	if strings.ContainsAny(p.Username+p.Password, ",\"\r\n") {
		return errors.New("用户名或密码包含 Loon 保留字符")
	}
	return nil
}

func (loonRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	var lines []string
	for _, p := range nodes {
		switch p.Type {
		case "ss":
			lines = append(lines, fmt.Sprintf("%s = Shadowsocks,%s,%d,%s,\"%s\",udp=true", p.Name, p.Server, p.Port, p.SS.Method, p.Password))
		case "socks5":
			// Written from the Loon manual; untested on a real client.
			lines = append(lines, fmt.Sprintf("%s = socks5,%s,%d,%s,\"%s\"", p.Name, p.Server, p.Port, p.Username, p.Password))
		case "anytls":
			// Written from the Loon manual; untested on a real client.
			lines = append(lines, fmt.Sprintf("%s = anytls,%s,%d,\"%s\",sni=%s,udp=true", p.Name, p.Server, p.Port, p.Password, p.TLS.SNI))
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}
