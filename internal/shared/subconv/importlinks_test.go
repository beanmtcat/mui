package subconv

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func parseOne(t *testing.T, line string) ImportedLink {
	t.Helper()
	got, err := ParseShareLinks(line)
	if err != nil {
		t.Fatalf("ParseShareLinks(%q): %v", line, err)
	}
	if len(got) != 1 {
		t.Fatalf("ParseShareLinks(%q) = %d results", line, len(got))
	}
	return got[0]
}

func TestParseShareLinksSS(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	psk := "MTIzNDU2Nzg5MDEyMzQ1Ng=="
	cases := []struct {
		name, line                      string
		method, password, host, display string
		port                            int
	}{
		{"sip002 base64", "ss://" + b64("aes-256-gcm:p@ss:w#rd") + "@1.2.3.4:8388#%F0%9F%87%AD%F0%9F%87%B0%20HK%2001", "aes-256-gcm", "p@ss:w#rd", "1.2.3.4", "🇭🇰 HK 01", 8388},
		{"sip002 padded std base64", "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:abcdefgh")) + "@Example.COM.:443/?#n", "chacha20-ietf-poly1305", "abcdefgh", "example.com", "n", 443},
		{"sip002 percent 2022", "ss://2022-blake3-aes-128-gcm:" + strings.ReplaceAll(strings.ReplaceAll(psk, "=", "%3D"), "+", "%2B") + "@[2001:db8::1]:443#v6", "2022-blake3-aes-128-gcm", psk, "2001:db8::1", "v6", 443},
		{"sip002 fully percent-encoded 2022", "ss://" + url.QueryEscape("2022-blake3-aes-128-gcm:"+psk) + "@1.2.3.4:443#pe", "2022-blake3-aes-128-gcm", psk, "1.2.3.4", "pe", 443},
		{"sip002 fully percent-encoded aead", "ss://aes-256-gcm%3Ap%40ss%3Aword@1.2.3.4:8388#pa", "aes-256-gcm", "p@ss:word", "1.2.3.4", "pa", 8388},
		{"legacy whole base64", "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pa@ss@host.example:1234")) + "#old", "aes-128-gcm", "pa@ss", "host.example", "old", 1234},
		{"no name", "ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:80", "aes-128-gcm", "abcdefgh", "1.2.3.4", "ss 1.2.3.4:80", 80},
		{"bad percent in name kept raw", "ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:80#100%", "aes-128-gcm", "abcdefgh", "1.2.3.4", "100%", 80},
		{"ipv4-mapped v6", "ss://" + b64("aes-128-gcm:abcdefgh") + "@[::ffff:1.2.3.4]:80#m", "aes-128-gcm", "abcdefgh", "1.2.3.4", "m", 80},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := parseOne(t, c.line)
			if l.Status != ImportOK || l.Protocol != "ss" || l.Method != c.method || l.Password != c.password || l.Host != c.host || l.Port != c.port || l.Name != c.display {
				t.Fatalf("got %+v", l)
			}
		})
	}
}

func TestParseShareLinksSOCKSAndAnyTLS(t *testing.T) {
	l := parseOne(t, "socks5://us%40er:p%3Ass%2Cw@socks.example:1080#S")
	if l.Status != ImportOK || l.Protocol != "socks5" || l.Username != "us@er" || l.Password != "p:ss,w" || l.Host != "socks.example" || l.Port != 1080 {
		t.Fatalf("socks5: %+v", l)
	}
	l = parseOne(t, "socks://"+base64.StdEncoding.EncodeToString([]byte("user:password"))+"@1.1.1.1:1080#v2rayN")
	if l.Status != ImportOK || l.Username != "user" || l.Password != "password" {
		t.Fatalf("socks base64: %+v", l)
	}
	l = parseOne(t, "socks://"+base64.StdEncoding.EncodeToString([]byte("user:password@1.1.1.1:1080")))
	if l.Status != ImportOK || l.Host != "1.1.1.1" || l.Port != 1080 || l.Username != "user" {
		t.Fatalf("socks whole base64: %+v", l)
	}
	l = parseOne(t, "anytls://pa%23ss%20word@1.2.3.4:443/?sni=Cdn.Example.com&insecure=1#A")
	if l.Status != ImportOK || l.Protocol != "anytls" || l.Password != "pa#ss word" || l.SNI != "cdn.example.com" {
		t.Fatalf("anytls: %+v", l)
	}
	l = parseOne(t, "anytls://secret@node.example:443")
	if l.Status != ImportOK || l.SNI != "node.example" {
		t.Fatalf("anytls host sni: %+v", l)
	}
	l = parseOne(t, "anytls://secret@1.2.3.4:443?peer=p.example")
	if l.Status != ImportOK || l.SNI != "p.example" {
		t.Fatalf("anytls peer: %+v", l)
	}
}

func TestParseShareLinksBase64Block(t *testing.T) {
	plain := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:abcdefgh")) + "@1.2.3.4:80#a\r\n\r\nvmess://eyJ2IjoiMiJ9\nanytls://pw@x.example:443#b\n"
	enc := base64.StdEncoding.EncodeToString([]byte(plain))
	// Clients wrap long Base64 lines.
	wrapped := enc[:20] + "\n" + enc[20:] + "\n"
	for _, text := range []string{plain, wrapped, base64.RawURLEncoding.EncodeToString([]byte(plain))} {
		got, err := ParseShareLinks(text)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 || got[0].Status != ImportOK || got[1].Status != ImportUnsupported || got[2].Status != ImportOK {
			t.Fatalf("got %+v", got)
		}
		if got[1].Reason != "VMess 不支持，将跳过" || got[0].Line != 1 || got[1].Line != 3 {
			t.Fatalf("got %+v", got)
		}
	}
}

func TestParseShareLinksMalformed(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	cases := map[string]string{
		"STATUS=剩余流量":      "无法识别",
		"://x":             "无法识别",
		"1ss://x":          "无法识别",
		"ss://@1.2.3.4:80": "Base64",
		"ss://!!!":         "Base64",
		"ss://" + b64("aes-128-gcm") + "@1.2.3.4:80":                                           "缺少加密方式或密码",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4":                                     "地址或端口",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@2001:db8::1:80":                              "地址或端口",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:0":                                   "1-65535",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:70000":                               "1-65535",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@bad host:80":                                 "地址格式无效",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@-a.example:80":                               "地址格式无效",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@[fe80::1%25eth0]:80":                         "地址格式无效",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:80/x":                                "地址格式无效",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:80/?plugin=obfs-local%3Bobfs%3Dhttp": "plugin",
		"ss://2022-blake3-aes-128-gcm:a%3Ab@1.2.3.4:80":                                        "iPSK",
		"ss://aes-128-gcm:%zz@1.2.3.4:80":                                                      "编码无效",
		"ss://" + b64("aes-128-gcm:abcdefgh") + "@1.2.3.4:80?a=%zz":                            "参数格式无效",
		"socks5://1.2.3.4:1080":                                                                "用户名和密码",
		"socks5://user:@1.2.3.4:1080":                                                          "用户名和密码",
		"socks://bm90LWEtY29sb24@1.2.3.4:1080":                                                 "用户信息无效",
		"anytls://@1.2.3.4:443":                                                                "缺少密码",
		"anytls://pw@1.2.3.4:443":                                                              "SNI",
		"anytls://pw@1.2.3.4:443?sni=5.6.7.8":                                                  "必须是域名",
		"anytls://pw@1.2.3.4:443?sni=bad_%20name":                                              "SNI",
	}
	for line, want := range cases {
		l := parseOne(t, line)
		if l.Status != ImportInvalid || !strings.Contains(l.Reason, want) {
			t.Errorf("%q: got %+v, want reason containing %q", line, l, want)
		}
		if l.Password != "" || l.Username != "" || l.Protocol != "" {
			t.Errorf("%q: secrets or protocol kept on an invalid line: %+v", line, l)
		}
	}
	for _, scheme := range []string{"vless", "trojan", "hysteria2", "hy2", "tuic", "ssr", "Foo"} {
		l := parseOne(t, scheme+"://x@1.2.3.4:443#n")
		if l.Status != ImportUnsupported || !strings.HasSuffix(l.Reason, "不支持，将跳过") || l.Name != "n" {
			t.Errorf("%s: %+v", scheme, l)
		}
	}
}

func TestParseShareLinksLimitsAndComments(t *testing.T) {
	if _, err := ParseShareLinks("\n  \n# comment\n// c\n; c\n"); !errors.Is(err, ErrImportEmpty) {
		t.Fatalf("empty: %v", err)
	}
	if _, err := ParseShareLinks(strings.Repeat("x", MaxImportBytes+1)); !errors.Is(err, ErrImportTooLarge) {
		t.Fatalf("large: %v", err)
	}
	if _, err := ParseShareLinks(strings.Repeat("vless://x\n", MaxImportLines+1)); !errors.Is(err, ErrImportTooMany) {
		t.Fatalf("many: %v", err)
	}
	if got, err := ParseShareLinks(strings.Repeat("vless://x\n# c\n\n", MaxImportLines)); err != nil || len(got) != MaxImportLines {
		t.Fatalf("at limit: %d %v", len(got), err)
	}
	if _, err := ParseShareLinks("ss://\xff"); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	got, err := ParseShareLinks("\ufeffss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:abcdefgh")) + "@1.2.3.4:80#%E5%90%8D%00\x01字")
	if err != nil || got[0].Name != "名字" {
		t.Fatalf("BOM / control characters: %+v %v", got, err)
	}
	long := strings.Repeat("长", 60)
	got, _ = ParseShareLinks("ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:abcdefgh")) + "@1.2.3.4:80#" + long)
	if len(got[0].Name) > 100 || !strings.HasPrefix(long, got[0].Name) {
		t.Fatalf("long name: %d %q", len(got[0].Name), got[0].Name)
	}
}

func TestDetectRegion(t *testing.T) {
	cases := map[string]string{
		"印度尼西亚 01": "ID", "印度尼西亞": "ID", "印度 02": "IN",
		"🇯🇵 东京 01": "JP", "🇬🇧 London": "GB", "香港 IPLC": "HK", "Hong Kong 02": "HK", "US-LA-01": "US", "HK01": "HK",
		"UK 01": "GB", "日本 Osaka": "JP", "in the cloud": "", "hk lower": "", "HKBN": "", "Germany": "DE", "": "",
	}
	for name, want := range cases {
		if got := DetectRegion(name); got != want {
			t.Errorf("DetectRegion(%q) = %q, want %q", name, got, want)
		}
	}
	if RegionLabel("HK") != "香港" || RegionLabel("ZZ") != "" {
		t.Fatal("RegionLabel")
	}
}
