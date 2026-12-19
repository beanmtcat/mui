package subconv

import (
	"fmt"

	"mui/internal/shared"
)

// Renderer produces one subscription format from the intermediate model.
type Renderer interface {
	// Format is the subscription format name, such as "surge".
	Format() string
	// Check reports why a live node cannot appear in this format.
	Check(ProxyNode) error
	// Encode renders nodes that passed Check, in order.
	Encode([]ProxyNode) ([]byte, error)
}

var renderers = map[string]Renderer{}

func register(r Renderer) { renderers[r.Format()] = r }

// aliases maps other accepted ?target= spellings to a format name.
var aliases = map[string]string{
	"singbox":      "sing-box",
	"clash":        "mihomo",
	"clash-meta":   "mihomo",
	"shadowrocket": "uri",
	"base64":       "uri",
	"quantumultx":  "quanx",
	"qx":           "quanx",
}

func init() {
	register(singBoxRenderer{})
	register(surgeRenderer{})
	register(v2rayNRenderer{})
	register(clashRenderer{format: "mihomo", client: "Mihomo", caps: mihomoCaps})
	register(clashRenderer{format: "stash", client: "Stash", caps: stashCaps})
	register(uriRenderer{caps: shadowrocketCaps})
	register(quanXRenderer{caps: quanXCaps})
	register(loonRenderer{caps: loonCaps})
}

// Lookup returns the renderer for a format name or one of its aliases.
func Lookup(format string) (Renderer, bool) {
	if name, ok := aliases[format]; ok {
		format = name
	}
	r, ok := renderers[format]
	return r, ok
}

// Formats lists the format names in a stable order, for error messages and
// the admin interface.
func Formats() []string {
	return []string{"surge", "sing-box", "v2rayn", "uri", "mihomo", "stash", "quanx", "loon"}
}

// Render renders items in a format. excluded lists each left-out node as
// "name: reason", in item order.
func Render(format string, items []shared.SubscriptionItem) ([]byte, []string, error) {
	r, ok := Lookup(format)
	if !ok {
		return nil, nil, fmt.Errorf("不支持的订阅格式 %q", format)
	}
	nodes, excluded := selectNodes(r, items)
	body, err := r.Encode(nodes)
	return body, excluded, err
}

// selectNodes normalises items and keeps the live nodes a renderer accepts.
func selectNodes(r Renderer, items []shared.SubscriptionItem) ([]ProxyNode, []string) {
	excluded := []string{}
	nodes := make([]ProxyNode, 0, len(items))
	for _, item := range items {
		p := Normalize(item)
		if !p.Active {
			excluded = append(excluded, p.Name+": 节点未生效或已停用")
			continue
		}
		if err := r.Check(p); err != nil {
			excluded = append(excluded, p.Name+": "+err.Error())
			continue
		}
		nodes = append(nodes, p)
	}
	return nodes, excluded
}
