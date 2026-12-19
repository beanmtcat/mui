package subconv

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits for pasted import text. A request over either limit is refused as a
// whole instead of being parsed in part.
const (
	MaxImportBytes = 256 << 10
	MaxImportLines = 500
)

// Parse results of one pasted line.
const (
	ImportOK          = ""            // parsed; the caller decides whether to create it
	ImportUnsupported = "unsupported" // a protocol this panel cannot host
	ImportInvalid     = "invalid"     // malformed, or a feature this panel cannot represent
)

// ImportedLink is one share link parsed from pasted text. Password is the
// seller's secret: callers must never send it back to the browser.
type ImportedLink struct {
	Line     int
	Scheme   string
	Status   string
	Reason   string
	Protocol string // ss, socks5 or anytls when Status is ImportOK
	Name     string
	Host     string // normalized: lower-case domain, IPv4, or IPv6 without brackets
	Port     int
	Method   string
	Username string
	Password string
	SNI      string
}

var (
	ErrImportTooLarge = fmt.Errorf("导入内容不能超过 %d KiB", MaxImportBytes>>10)
	ErrImportTooMany  = fmt.Errorf("导入内容不能超过 %d 行", MaxImportLines)
	ErrImportEmpty    = errors.New("没有可解析的内容")
)

var unsupportedSchemes = map[string]string{
	"vmess": "VMess", "vless": "VLESS", "trojan": "Trojan", "hysteria": "Hysteria", "hysteria2": "Hysteria2", "hy2": "Hysteria2",
	"tuic": "TUIC", "wireguard": "WireGuard", "wg": "WireGuard", "ssr": "ShadowsocksR", "snell": "Snell", "http": "HTTP", "https": "HTTPS",
	"juicity": "Juicity", "mieru": "Mieru", "naive": "NaïveProxy", "ssh": "SSH",
}

// ParseShareLinks parses pasted share links: one per line, or a whole
// Base64 block as served by v2rayN and Shadowrocket subscriptions. Blank lines
// and comment lines are dropped; every other line gets a result.
func ParseShareLinks(text string) ([]ImportedLink, error) {
	if len(text) > MaxImportBytes {
		return nil, ErrImportTooLarge
	}
	text = strings.TrimPrefix(text, "\ufeff")
	if !strings.Contains(text, "://") {
		if decoded, ok := decodeBase64Block(text); ok && strings.Contains(decoded, "://") {
			text = strings.TrimPrefix(decoded, "\ufeff")
		}
	}
	if !utf8.ValidString(text) {
		return nil, errors.New("导入内容必须是 UTF-8 文本")
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []ImportedLink
	for i, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if len(out) == MaxImportLines {
			return nil, ErrImportTooMany
		}
		out = append(out, parseShareLink(i+1, line))
	}
	if len(out) == 0 {
		return nil, ErrImportEmpty
	}
	return out, nil
}

func parseShareLink(lineNo int, line string) ImportedLink {
	l := ImportedLink{Line: lineNo}
	idx := strings.Index(line, "://")
	if idx <= 0 || !validScheme(line[:idx]) {
		l.Status, l.Reason = ImportInvalid, "无法识别，将跳过"
		return l
	}
	l.Scheme = strings.ToLower(line[:idx])
	body := line[idx+3:]
	body, l.Name = cutFragment(body)
	var err error
	switch l.Scheme {
	case "ss":
		l.Protocol = "ss"
		err = parseSS(&l, body)
	case "socks", "socks5":
		l.Protocol = "socks5"
		err = parseSOCKS(&l, body)
	case "anytls":
		l.Protocol = "anytls"
		err = parseAnyTLS(&l, body)
	default:
		label := unsupportedSchemes[l.Scheme]
		if label == "" {
			label = l.Scheme
		}
		l.Status, l.Reason = ImportUnsupported, label+" 不支持，将跳过"
		return l
	}
	if err != nil {
		l.Protocol, l.Status, l.Reason = "", ImportInvalid, err.Error()
		l.Password, l.Username = "", ""
		return l
	}
	if l.Name == "" {
		l.Name = l.Protocol + " " + net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
	}
	return l
}

func validScheme(s string) bool {
	for i, r := range s {
		if r > unicode.MaxASCII || !(unicode.IsLetter(r) || i > 0 && (unicode.IsDigit(r) || r == '+' || r == '-' || r == '.')) {
			return false
		}
	}
	return len(s) <= 32
}

// cutFragment splits off the node name. It is percent-decoded when that is
// valid; otherwise kept as written. Control characters are dropped and the
// result is cut to 100 bytes on a character boundary.
func cutFragment(body string) (string, string) {
	rest, frag, ok := strings.Cut(body, "#")
	if !ok {
		return body, ""
	}
	if v, err := url.PathUnescape(frag); err == nil && utf8.ValidString(v) {
		frag = v
	}
	frag = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, frag)
	frag = strings.TrimSpace(frag)
	for len(frag) > 100 {
		_, size := utf8.DecodeLastRuneInString(frag)
		frag = frag[:len(frag)-size]
	}
	return rest, strings.TrimSpace(frag)
}

// splitQuery cuts "host:port/?a=b" into the address and its query.
func splitQuery(s string) (string, url.Values, error) {
	addr, query, _ := strings.Cut(s, "?")
	addr = strings.TrimSuffix(addr, "/")
	if strings.Contains(addr, "/") {
		return "", nil, errors.New("地址格式无效")
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return "", nil, errors.New("参数格式无效")
	}
	return addr, values, nil
}

func parseHostPort(l *ImportedLink, addr string) error {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("地址或端口格式无效（IPv6 需写成 [地址]:端口）")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("端口必须在 1-65535 之间")
	}
	norm, ok := NormalizeImportHost(host)
	if !ok {
		return errors.New("地址格式无效")
	}
	l.Host, l.Port = norm, port
	return nil
}

// NormalizeImportHost returns the form used to compare addresses: IPs in
// canonical form, domains in lower case without a trailing dot.
func NormalizeImportHost(host string) (string, bool) {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if host == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", false
		}
		return ip.Unmap().String(), true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) > 253 || host == "" {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", false
			}
		}
	}
	return host, true
}

func parseSS(l *ImportedLink, body string) error {
	var userinfo, addr string
	var query url.Values
	if at := strings.LastIndex(body, "@"); at >= 0 {
		// SIP002: method:password, Base64 or percent-encoded.
		userinfo = body[:at]
		var err error
		if addr, query, err = splitQuery(body[at+1:]); err != nil {
			return err
		}
		// Some exporters percent-encode the whole userinfo, colon included
		// (2022-blake3-aes-128-gcm%3Apsk%3D%3D). Base64 never contains '%',
		// so such userinfo is decoded first and read as method:password.
		unescaped, unescapeErr := url.PathUnescape(userinfo)
		switch {
		case strings.Contains(userinfo, ":"):
			if err := splitSSUser(l, userinfo, true); err != nil {
				return err
			}
		case strings.Contains(userinfo, "%") && unescapeErr == nil && strings.Contains(unescaped, ":"):
			if err := splitSSUser(l, unescaped, false); err != nil {
				return err
			}
		default:
			decoded, ok := decodeBase64Block(userinfo)
			if !ok {
				return errors.New("SS 用户信息不是有效的 Base64")
			}
			if err := splitSSUser(l, decoded, false); err != nil {
				return err
			}
		}
	} else {
		// Legacy: base64(method:password@host:port), optional query after it.
		encoded, q, _ := strings.Cut(body, "?")
		encoded = strings.TrimSuffix(encoded, "/")
		decoded, ok := decodeBase64Block(encoded)
		if !ok {
			return errors.New("SS 链接不是有效的 Base64")
		}
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return errors.New("SS 链接缺少地址")
		}
		if err := splitSSUser(l, decoded[:at], false); err != nil {
			return err
		}
		addr = decoded[at+1:]
		var err error
		if query, err = url.ParseQuery(q); err != nil {
			return errors.New("参数格式无效")
		}
	}
	if query.Get("plugin") != "" {
		return errors.New("带插件（plugin）的 SS 暂不支持")
	}
	if strings.HasPrefix(l.Method, "2022-") && strings.Contains(l.Password, ":") {
		return errors.New("SS 2022 多用户（iPSK:uPSK）暂不支持")
	}
	return parseHostPort(l, addr)
}

func splitSSUser(l *ImportedLink, userinfo string, escaped bool) error {
	method, password, ok := strings.Cut(userinfo, ":")
	if !ok || method == "" || password == "" {
		return errors.New("SS 缺少加密方式或密码")
	}
	if escaped {
		var err error
		if method, err = url.PathUnescape(method); err != nil {
			return errors.New("SS 加密方式编码无效")
		}
		if password, err = url.PathUnescape(password); err != nil {
			return errors.New("SS 密码编码无效")
		}
	}
	l.Method, l.Password = strings.ToLower(strings.TrimSpace(method)), password
	return nil
}

func parseSOCKS(l *ImportedLink, body string) error {
	at := strings.LastIndex(body, "@")
	if at < 0 {
		// Some clients put the whole user:pass@host:port in Base64.
		encoded, _, _ := strings.Cut(body, "?")
		decoded, ok := decodeBase64Block(strings.TrimSuffix(encoded, "/"))
		if !ok || !strings.Contains(decoded, "@") {
			return errors.New("SOCKS5 节点需要用户名和密码")
		}
		body, at = decoded, strings.LastIndex(decoded, "@")
		user, pass, _ := strings.Cut(body[:at], ":")
		l.Username, l.Password = user, pass
	} else {
		userinfo := body[:at]
		if !strings.Contains(userinfo, ":") {
			decoded, ok := decodeBase64Block(userinfo)
			if !ok || !strings.Contains(decoded, ":") {
				return errors.New("SOCKS5 用户信息无效")
			}
			l.Username, l.Password, _ = strings.Cut(decoded, ":")
		} else {
			user, pass, _ := strings.Cut(userinfo, ":")
			var err error
			if l.Username, err = url.PathUnescape(user); err != nil {
				return errors.New("SOCKS5 用户名编码无效")
			}
			if l.Password, err = url.PathUnescape(pass); err != nil {
				return errors.New("SOCKS5 密码编码无效")
			}
		}
	}
	if l.Username == "" || l.Password == "" {
		return errors.New("SOCKS5 节点需要用户名和密码")
	}
	addr, _, err := splitQuery(body[at+1:])
	if err != nil {
		return err
	}
	return parseHostPort(l, addr)
}

func parseAnyTLS(l *ImportedLink, body string) error {
	at := strings.LastIndex(body, "@")
	if at <= 0 {
		return errors.New("AnyTLS 缺少密码")
	}
	password, err := url.PathUnescape(body[:at])
	if err != nil || password == "" {
		return errors.New("AnyTLS 密码编码无效")
	}
	l.Password = password
	addr, query, err := splitQuery(body[at+1:])
	if err != nil {
		return err
	}
	if err := parseHostPort(l, addr); err != nil {
		return err
	}
	l.SNI = strings.ToLower(strings.TrimSpace(query.Get("sni")))
	if l.SNI == "" {
		l.SNI = strings.ToLower(strings.TrimSpace(query.Get("peer")))
	}
	if l.SNI == "" {
		if _, err := netip.ParseAddr(l.Host); err != nil {
			l.SNI = l.Host
		}
	}
	if l.SNI == "" {
		return errors.New("AnyTLS 需要 SNI 域名（链接缺少 sni 参数）")
	}
	if sni, ok := NormalizeImportHost(l.SNI); !ok || sni != l.SNI {
		return errors.New("AnyTLS 的 SNI 不是有效的域名")
	}
	if _, err := netip.ParseAddr(l.SNI); err == nil {
		return errors.New("AnyTLS 的 SNI 必须是域名")
	}
	return nil
}

// decodeBase64Block decodes standard or URL-safe Base64, padded or not,
// ignoring whitespace. The result must be valid UTF-8.
func decodeBase64Block(s string) (string, bool) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "", false
	}
	trimmed := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(trimmed); err == nil && utf8.Valid(raw) {
			return string(raw), true
		}
	}
	return "", false
}
