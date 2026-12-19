package server

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxUserAgent = 256

// The User-Agent is whatever the client chose to send, so it is kept short
// and printable, and only ever shown as a hint, never trusted.
func cleanUserAgent(ua string) string {
	ua = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(ua))
	for len(ua) > maxUserAgent {
		_, size := utf8.DecodeLastRuneInString(ua)
		ua = ua[:len(ua)-size]
	}
	return ua
}

// Order matters: wrappers name the core they embed (Stash says Clash, the
// sing-box apps say sing-box), so the more specific pattern comes first.
var clientPatterns = []struct {
	re   *regexp.Regexp
	name string
	// target is the subscription format an automatic subscription serves
	// this client; empty falls back to the Base64 URI list.
	target string
}{
	{regexp.MustCompile(`Surge (iOS|Mac)/(\S+)`), "Surge $1 $2", "surge"},
	{regexp.MustCompile(`^Surge/(\S+)`), "Surge $1", "surge"},
	{regexp.MustCompile(`(?i)^Stash/(\S+)`), "Stash $1", "stash"},
	{regexp.MustCompile(`(?i)^Shadowrocket/(\S+)`), "Shadowrocket $1", "uri"},
	{regexp.MustCompile(`(?i)^Quantumult X/(\S+)`), "Quantumult X $1", "quanx"},
	{regexp.MustCompile(`(?i)^Loon/(\S+)`), "Loon $1", "loon"},
	{regexp.MustCompile(`(?i)^Egern/(\S+)`), "Egern $1", ""},
	{regexp.MustCompile(`^SFI/(\S+)`), "sing-box iOS $1", "sing-box"},
	{regexp.MustCompile(`^SFM/(\S+)`), "sing-box macOS $1", "sing-box"},
	{regexp.MustCompile(`^SFT/(\S+)`), "sing-box tvOS $1", "sing-box"},
	{regexp.MustCompile(`^SFA/(\S+)`), "sing-box Android $1", "sing-box"},
	{regexp.MustCompile(`(?i)Hiddify\w*/v?(\S+)`), "Hiddify $1", ""},
	{regexp.MustCompile(`(?i)NekoBox/(\S+)`), "NekoBox $1", ""},
	{regexp.MustCompile(`(?i)^karing/(\S+)`), "Karing $1", ""},
	{regexp.MustCompile(`(?i)^sing-box[/ ]v?(\S+)`), "sing-box $1", "sing-box"},
	{regexp.MustCompile(`(?i)clash-verge/v?(\S+)`), "Clash Verge $1", "mihomo"},
	{regexp.MustCompile(`(?i)FlClash/v?(\S+)`), "FlClash $1", "mihomo"},
	{regexp.MustCompile(`(?i)ClashMetaForAndroid/(\S+)`), "Clash Meta for Android $1", "mihomo"},
	{regexp.MustCompile(`(?i)ClashX(?: Pro| Meta)?/(\S+)`), "ClashX $1", "mihomo"},
	{regexp.MustCompile(`(?i)Clash ?for ?Windows/(\S+)`), "Clash for Windows $1", "mihomo"},
	{regexp.MustCompile(`(?i)^mihomo/v?(\S+)`), "mihomo $1", "mihomo"},
	{regexp.MustCompile(`(?i)^clash\.meta/v?(\S+)`), "Clash.Meta $1", "mihomo"},
	{regexp.MustCompile(`(?i)^clash`), "Clash", "mihomo"},
	{regexp.MustCompile(`(?i)^v2rayNG/(\S+)`), "v2rayNG $1", "v2rayn"},
	{regexp.MustCompile(`(?i)^v2rayN/(\S+)`), "v2rayN $1", "v2rayn"},
	{regexp.MustCompile(`(?i)subconverter`), "订阅转换服务", ""},
	{regexp.MustCompile(`^curl/(\S+)`), "curl $1", ""},
	{regexp.MustCompile(`^Wget/(\S+)`), "Wget $1", ""},
	{regexp.MustCompile(`^(Go-http-client|python-requests|okhttp)/`), "程序请求 $1", ""},
	{regexp.MustCompile(`^Mozilla/`), "浏览器", ""},
}

// autoFallbackTarget is served to clients an automatic subscription does
// not recognise: Base64 share links are the most widely understood.
const autoFallbackTarget = "uri"

// clientTarget picks the format an automatic subscription serves a client.
func clientTarget(ua string) string {
	if decoded, err := url.PathUnescape(ua); err == nil {
		ua = decoded
	}
	for _, pattern := range clientPatterns {
		if pattern.re.MatchString(ua) {
			if pattern.target != "" {
				return pattern.target
			}
			break
		}
	}
	return autoFallbackTarget
}

// clientName turns a User-Agent into a readable software name, or "" when
// it is not one we recognise.
func clientName(ua string) string {
	if decoded, err := url.PathUnescape(ua); err == nil {
		ua = decoded // Quantumult X sends "Quantumult%20X/1.4".
	}
	for _, pattern := range clientPatterns {
		if match := pattern.re.FindStringSubmatchIndex(ua); match != nil {
			return strings.TrimSpace(string(pattern.re.ExpandString(nil, pattern.name, ua, match)))
		}
	}
	return ""
}
