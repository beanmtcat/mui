package subconv

import (
	"errors"
	"fmt"
	"strings"
)

// surgeRenderer emits a [Proxy] section for policy-path or a profile.
type surgeRenderer struct{}

func (surgeRenderer) Format() string { return "surge" }

func (surgeRenderer) Check(p ProxyNode) error {
	if p.Server == "" {
		return errors.New("无发布地址")
	}
	if strings.ContainsAny(p.Name, "=\r\n,#[]") {
		return errors.New("名称包含 Surge 保留字符")
	}
	if strings.ContainsAny(p.Password+p.ShadowTLS.Password, ",\r\n") {
		return errors.New("密码包含 Surge 保留字符")
	}
	switch p.Type {
	case "ss":
		switch p.SS.Method {
		case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
			return nil
		}
		return errors.New("Surge 不支持该 SS 加密方式")
	case "socks5":
		return nil
	case "anytls":
		if p.TLS.SNI == "" || strings.ContainsAny(p.TLS.SNI, ",\r\n \t") {
			return errors.New("AnyTLS 需要有效的 TLS 域名")
		}
		return nil
	case "snell":
		// A per-user Snell key is a sing-box extension Surge cannot send.
		if p.Snell.UserKey != "" || p.ShadowTLS.SNI != "" && p.ShadowTLS.Password == "" || p.ShadowTLS.SNI == "" && !p.Snell.SingleUser {
			return errors.New("Surge 订阅中的 Snell 节点需启用 ShadowTLS，且服务器 Agent 需为新版")
		}
		return nil
	default:
		return errors.New("Surge 订阅不支持该协议")
	}
}

func (surgeRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	lines := []string{"[Proxy]"}
	for _, p := range nodes {
		switch p.Type {
		case "ss":
			lines = append(lines, fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=%s, udp-relay=true", p.Name, p.Server, p.Port, p.SS.Method, p.Password))
		case "socks5":
			// 节点监听与链路转发都只开了 TCP（未放行或转发 SOCKS5 UDP ASSOCIATE 端口），不加 udp-relay=true。
			lines = append(lines, fmt.Sprintf("%s = socks5, %s, %d, username=%s, password=%s", p.Name, p.Server, p.Port, p.Username, p.Password))
		case "anytls":
			// A chain connects to its entry address but verifies the landing
			// node's TLS identity. Keep SNI explicit and certificate checks on.
			// Surge supports AnyTLS UDP over TCP automatically without udp-relay.
			lines = append(lines, fmt.Sprintf("%s = anytls, %s, %d, password=%s, sni=%s", p.Name, p.Server, p.Port, p.Password, p.TLS.SNI))
		case "snell":
			// Surge enables Snell v3–v6 UDP relay over TCP automatically without udp-relay.
			line := fmt.Sprintf("%s = snell, %s, %d, psk=%s, version=%d", p.Name, p.Server, p.Port, p.Password, p.Snell.Version)
			if p.Snell.Version == 5 && p.Snell.Obfs == "http" {
				line += ", obfs=http"
			}
			if p.ShadowTLS.SNI != "" {
				line += fmt.Sprintf(", shadow-tls-password=%s, shadow-tls-sni=%s, shadow-tls-version=3", p.ShadowTLS.Password, p.ShadowTLS.SNI)
			}
			lines = append(lines, line)
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}
