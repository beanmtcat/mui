package subconv

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// support says whether a client can use a protocol feature.
type support int

const (
	// unsupported: the client cannot use it. The node is skipped.
	unsupported support = iota
	// untested: the client may support it, but nobody has verified the
	// output yet. The node is skipped until a real client confirms it; then
	// switch the entry to supported and update the golden files.
	untested
	// supported: verified, the node is rendered.
	supported
)

// caps is a client's capability table for the formats added after the
// original three (sing-box, Surge and v2rayN keep their own checks).
//
// Snell has no encoder in these formats yet: its entries may only be
// unsupported or untested.
type caps struct {
	SSAEAD          support // aes-*-gcm, (x)chacha20-ietf-poly1305
	SS2022          support // 2022-blake3-aes-*-gcm, single user
	SS2022MultiUser support // SS 2022 "server:user" password
	SS2022ChaCha    support // 2022-blake3-chacha20-poly1305
	SOCKS5          support
	AnyTLS          support
	SnellV5         support // Snell v5 (with or without ShadowTLS v3)
	SnellV6         support
}

var (
	mihomoCaps = caps{
		SSAEAD: supported, SS2022: supported, SS2022MultiUser: untested, SS2022ChaCha: untested,
		SOCKS5: supported, AnyTLS: supported, SnellV5: unsupported, SnellV6: unsupported,
	}
	stashCaps = caps{
		SSAEAD: supported, SS2022: untested, SS2022MultiUser: untested, SS2022ChaCha: untested,
		SOCKS5: supported, AnyTLS: untested, SnellV5: untested, SnellV6: unsupported,
	}
	shadowrocketCaps = caps{
		SSAEAD: supported, SS2022: supported, SS2022MultiUser: untested, SS2022ChaCha: untested,
		SOCKS5: supported, AnyTLS: untested, SnellV5: untested, SnellV6: untested,
	}
	quanXCaps = caps{
		SSAEAD: supported, SS2022: untested, SS2022MultiUser: untested, SS2022ChaCha: unsupported,
		SOCKS5: supported, AnyTLS: unsupported, SnellV5: unsupported, SnellV6: unsupported,
	}
	loonCaps = caps{
		SSAEAD: supported, SS2022: supported, SS2022MultiUser: untested, SS2022ChaCha: untested,
		SOCKS5: untested, AnyTLS: untested, SnellV5: untested, SnellV6: unsupported,
	}
)

func ssAEAD(method string) bool {
	switch method {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
		return true
	}
	return false
}

func supportError(client, feature string, s support) error {
	switch s {
	case supported:
		return nil
	case untested:
		// No space between a Chinese word and the next one.
		sep := " "
		if r, _ := utf8.DecodeLastRuneInString(feature); unicode.Is(unicode.Han, r) {
			sep = ""
		}
		return fmt.Errorf("%s%s在 %s 中待实测，暂不输出", feature, sep, client)
	default:
		return fmt.Errorf("%s 不支持 %s", client, feature)
	}
}

// check applies a capability table to one live node.
func (c caps) check(client string, p ProxyNode) error {
	if p.Server == "" {
		return errors.New("无发布地址")
	}
	switch p.Type {
	case "ss":
		switch {
		case ssAEAD(p.SS.Method):
			return supportError(client, "SS "+p.SS.Method, c.SSAEAD)
		case p.SS.Method == "2022-blake3-aes-128-gcm" || p.SS.Method == "2022-blake3-aes-256-gcm":
			if err := supportError(client, "SS 2022", c.SS2022); err != nil {
				return err
			}
		case p.SS.Method == "2022-blake3-chacha20-poly1305":
			if err := supportError(client, "SS 2022 chacha20", c.SS2022ChaCha); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s 不支持该 SS 加密方式", client)
		}
		if p.SS.MultiUser {
			return supportError(client, "SS 2022 多用户密码", c.SS2022MultiUser)
		}
		return nil
	case "socks5":
		return supportError(client, "SOCKS5", c.SOCKS5)
	case "anytls":
		if err := supportError(client, "AnyTLS", c.AnyTLS); err != nil {
			return err
		}
		if p.TLS.SNI == "" || strings.ContainsAny(p.TLS.SNI, ",\"\r\n \t") {
			return errors.New("AnyTLS 需要有效的 TLS 域名")
		}
		return nil
	case "snell":
		if p.Snell.UserKey != "" {
			return fmt.Errorf("%s 不支持旧版 Agent 的 Snell userkey", client)
		}
		s, feature := c.SnellV5, "Snell v5"
		if p.Snell.Version == 6 {
			s, feature = c.SnellV6, "Snell v6"
		}
		if s == supported {
			// Guard against switching an entry on before an encoder exists.
			return fmt.Errorf("尚未实现 %s 的 %s 输出", client, feature)
		}
		return supportError(client, feature, s)
	default:
		return fmt.Errorf("%s 订阅不支持该协议", client)
	}
}
