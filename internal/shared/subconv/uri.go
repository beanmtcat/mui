package subconv

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"mui/internal/shared"
)

// v2rayNRenderer emits a Base64-encoded, newline-separated list of share URIs.
type v2rayNRenderer struct{}

func (v2rayNRenderer) Format() string { return "v2rayn" }

func (v2rayNRenderer) Check(p ProxyNode) error {
	if p.Type != "ss" && p.Type != "anytls" && p.Type != "socks5" {
		return errors.New("v2rayN 订阅仅支持 SS、AnyTLS 和 SOCKS5 节点，不支持 Snell / ShadowTLS")
	}
	_, err := shareURI(p)
	return err
}

func (v2rayNRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	lines := make([]string, 0, len(nodes))
	for _, p := range nodes {
		line, err := shareURI(p)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))), nil
}

// ShareURI returns a node's share link (ss://, anytls:// or socks://),
// whether or not the node is live.
func ShareURI(item shared.SubscriptionItem) (string, error) {
	return shareURI(Normalize(item))
}

func shareURI(p ProxyNode) (string, error) {
	if p.Server == "" {
		return "", fmt.Errorf("缺少发布地址")
	}
	address := net.JoinHostPort(p.Server, fmt.Sprint(p.Port))
	// URI fragments and userinfo use percent escapes, not form-style '+' spaces.
	name := strings.ReplaceAll(url.QueryEscape(p.Name), "+", "%20")
	switch p.Type {
	case "socks5":
		return "socks://" + base64.RawURLEncoding.EncodeToString([]byte(p.Username+":"+p.Password)) + "@" + address + "#" + name, nil
	case "ss":
		return "ss://" + base64.RawURLEncoding.EncodeToString([]byte(p.SS.Method+":"+p.Password)) + "@" + address + "#" + name, nil
	case "anytls":
		password := strings.ReplaceAll(url.QueryEscape(p.Password), "+", "%20")
		return "anytls://" + password + "@" + address + "?sni=" + url.QueryEscape(p.TLS.SNI) + "#" + name, nil
	default:
		return "", fmt.Errorf("该协议使用订阅配置")
	}
}
