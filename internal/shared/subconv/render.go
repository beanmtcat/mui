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

func init() {
	register(singBoxRenderer{})
	register(surgeRenderer{})
	register(v2rayNRenderer{})
}

// Lookup returns the renderer for a format.
func Lookup(format string) (Renderer, bool) {
	r, ok := renderers[format]
	return r, ok
}

// Render renders items in a format. excluded lists each left-out node as
// "name: reason", in item order.
func Render(format string, items []shared.SubscriptionItem) ([]byte, []string, error) {
	r, ok := Lookup(format)
	if !ok {
		return nil, nil, fmt.Errorf("不支持的订阅格式 %q", format)
	}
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
	body, err := r.Encode(nodes)
	return body, excluded, err
}
