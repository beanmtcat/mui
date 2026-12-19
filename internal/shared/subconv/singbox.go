package subconv

import (
	"encoding/json"
	"errors"
	"strconv"
)

// singBoxRenderer emits a {"outbounds": [...]} fragment.
type singBoxRenderer struct{}

func (singBoxRenderer) Format() string { return "sing-box" }

func (singBoxRenderer) Check(p ProxyNode) error {
	if p.Server == "" {
		return errors.New("无发布地址")
	}
	switch p.Type {
	case "ss", "socks5", "anytls":
		return nil
	case "snell":
		if p.ShadowTLS.SNI != "" && p.ShadowTLS.Password == "" {
			return errors.New("缺少 ShadowTLS 密码")
		}
		return nil
	default:
		return errors.New("不支持的协议")
	}
}

func (singBoxRenderer) Encode(nodes []ProxyNode) ([]byte, error) {
	// Reserve every original tag before allocating suffixes or detours. A
	// generated "Tokyo-2" must not displace an actual node named "Tokyo-2".
	reserved := make(map[string]bool, len(nodes))
	for _, p := range nodes {
		reserved[p.Name] = true
	}
	next := make(map[string]int)
	allocate := func(base string) string {
		if !reserved[base] {
			reserved[base] = true
			return base
		}
		for i := max(next[base], 2); ; i++ {
			tag := base + "-" + strconv.Itoa(i)
			if !reserved[tag] {
				reserved[tag] = true
				next[base] = i + 1
				return tag
			}
		}
	}
	seen := make(map[string]bool, len(nodes))
	outbounds := []map[string]any{}
	for _, p := range nodes {
		tag := p.Name
		if seen[tag] {
			tag = allocate(tag)
		}
		seen[p.Name] = true
		out := map[string]any{"tag": tag, "server": p.Server, "server_port": p.Port}
		var shadowOutbound map[string]any
		switch p.Type {
		case "ss":
			out["type"] = "shadowsocks"
			out["method"] = p.SS.Method
			out["password"] = p.Password
		case "snell":
			out["type"] = "snell"
			version := p.Snell.Version
			// The v5 TCP server uses the v4 client protocol. v6 has its own
			// implementation and must never be emitted as a v4 outbound.
			if version == 5 {
				version = 4
			}
			out["version"] = version
			if version == 6 {
				out["mode"] = "default"
			}
			out["psk"] = p.Password
			if p.Snell.UserKey != "" {
				out["userkey"] = p.Snell.UserKey
			}
			if p.Snell.Version == 5 && p.Snell.Obfs != "" && p.Snell.Obfs != "none" {
				out["obfs_mode"] = p.Snell.Obfs
			}
			if p.ShadowTLS.SNI != "" {
				shadowTag := allocate("shadowtls-" + tag)
				out["detour"] = shadowTag
				shadowOutbound = map[string]any{
					"type": "shadowtls", "tag": shadowTag,
					"server": p.Server, "server_port": p.Port,
					"version": 3, "password": p.ShadowTLS.Password,
					"tls": map[string]any{"enabled": true, "server_name": p.ShadowTLS.SNI},
				}
			}
		case "socks5":
			out["type"], out["version"], out["network"] = "socks", "5", "tcp"
			out["username"], out["password"] = p.Username, p.Password
		case "anytls":
			out["type"] = "anytls"
			out["password"] = p.Password
			out["tls"] = map[string]any{"enabled": true, "server_name": p.TLS.SNI}
		}
		outbounds = append(outbounds, out)
		if shadowOutbound != nil {
			outbounds = append(outbounds, shadowOutbound)
		}
	}
	return json.MarshalIndent(map[string]any{"outbounds": outbounds}, "", "  ")
}
