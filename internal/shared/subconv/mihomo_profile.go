package subconv

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"mui/internal/shared"
)

// DefaultMihomoProfileTemplate is used until an administrator saves their own.
//
//go:embed mihomo_profile.yaml
var DefaultMihomoProfileTemplate string

const (
	maxMihomoProfileTemplate = 64 << 10
	mihomoProxyNames         = "{{PROXY_NAMES}}"
)

// Mihomo's built-in policies; a node with one of these names would be
// indistinguishable from the policy.
var mihomoBuiltinPolicies = []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}

// mihomoTemplate is a parsed template: the document and its top-level map.
type mihomoTemplate struct {
	doc  *yaml.Node
	root *yaml.Node
}

func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func checkMihomoKeys(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		lines := make(map[string]int, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode {
				return fmt.Errorf("Mihomo 配置模板第 %d 行需要简单的键名，{{PROXY_NAMES}} 必须加引号", key.Line)
			}
			if first, ok := lines[key.Value]; ok {
				return fmt.Errorf("Mihomo 配置模板第 %d 行的键 %q 与第 %d 行重复", key.Line, key.Value, first)
			}
			lines[key.Value] = key.Line
		}
	}
	for _, child := range node.Content {
		if err := checkMihomoKeys(child); err != nil {
			return err
		}
	}
	return nil
}

func parseMihomoTemplate(template string) (mihomoTemplate, error) {
	if len(template) > maxMihomoProfileTemplate {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板不能超过 64 KiB")
	}
	if strings.ContainsAny(template, "\x00\r") {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板包含无效字符")
	}
	var doc yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(template))
	if err := decoder.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return mihomoTemplate{}, fmt.Errorf("Mihomo 配置模板不是有效的 YAML：%v", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板必须是 YAML 键值对配置")
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板只能包含一份 YAML 文档")
	}
	// Decoding into yaml.Node preserves comments and key order but skips
	// duplicate-key checks. Validate keys before looking up any field.
	if err := checkMihomoKeys(&doc); err != nil {
		return mihomoTemplate{}, err
	}
	t := mihomoTemplate{doc: &doc, root: doc.Content[0]}
	if proxies := mapValue(t.root, "proxies"); proxies != nil && !(proxies.Kind == yaml.SequenceNode && len(proxies.Content) == 0) && !(proxies.Kind == yaml.ScalarNode && proxies.Tag == "!!null") {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板中的 proxies 由订阅生成，请删除模板里的节点")
	}
	groups := mapValue(t.root, "proxy-groups")
	referenced := false
	if groups != nil && groups.Kind == yaml.SequenceNode {
		for _, group := range groups.Content {
			if group.Kind != yaml.MappingNode {
				return mihomoTemplate{}, errors.New("Mihomo 配置模板的 proxy-groups 每一项都必须是代理组配置")
			}
			if list := mapValue(group, "proxies"); list != nil && list.Kind == yaml.SequenceNode {
				for _, item := range list.Content {
					if item.Kind == yaml.ScalarNode && item.Value == mihomoProxyNames {
						referenced = true
					}
				}
			}
		}
	}
	if !referenced {
		return mihomoTemplate{}, errors.New(`Mihomo 配置模板需要 proxy-groups，并在至少一个代理组的 proxies 中写 "{{PROXY_NAMES}}"（需加引号），用于放入订阅节点`)
	}
	rules := mapValue(t.root, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode || len(rules.Content) == 0 {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板的 rules 必须以 MATCH 规则结尾")
	}
	last := rules.Content[len(rules.Content)-1]
	if last.Kind != yaml.ScalarNode || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(last.Value)), "MATCH,") {
		return mihomoTemplate{}, errors.New("Mihomo 配置模板的 rules 必须以 MATCH 规则结尾")
	}
	return t, nil
}

// ValidateMihomoProfileTemplate rejects templates Mihomo would refuse or that
// could not receive the subscription's nodes. CRLF is normalised first.
func ValidateMihomoProfileTemplate(template string) (string, error) {
	template = strings.ReplaceAll(template, "\r\n", "\n")
	if _, err := parseMihomoTemplate(template); err != nil {
		return "", err
	}
	return template, nil
}

// RenderMihomoProfile fills a Mihomo configuration template with the
// subscription's nodes: top-level proxies is generated, and each "{{PROXY_NAMES}}"
// entry in a proxy group's proxies becomes the node names. An empty template
// means the default. Comments and key order of the template are kept.
func RenderMihomoProfile(items []shared.SubscriptionItem, template string) ([]byte, []string, error) {
	if template == "" {
		template = DefaultMihomoProfileTemplate
	}
	t, err := parseMihomoTemplate(strings.ReplaceAll(template, "\r\n", "\n"))
	if err != nil {
		return nil, nil, err
	}
	r, _ := Lookup("mihomo")
	nodes, excluded := selectNodes(r, items)
	taken := map[string]bool{}
	for _, name := range mihomoBuiltinPolicies {
		taken[name] = true
	}
	groups := mapValue(t.root, "proxy-groups")
	for _, group := range groups.Content {
		if name := mapValue(group, "name"); name != nil {
			taken[name.Value] = true
		}
	}
	kept := make([]ProxyNode, 0, len(nodes))
	for _, p := range nodes {
		if taken[p.Name] {
			excluded = append(excluded, p.Name+": 与 Mihomo 配置模板中的代理组、内置策略或其他节点重名")
			continue
		}
		taken[p.Name] = true
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return nil, excluded, errors.New("没有可用于 Mihomo 的节点")
	}

	var proxies yaml.Node
	if err := proxies.Encode(clashProxies(kept)); err != nil {
		return nil, excluded, err
	}
	if existing := mapValue(t.root, "proxies"); existing != nil {
		*existing = proxies
	} else {
		// Put the nodes right before proxy-groups, where people expect them.
		key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"}
		at := len(t.root.Content)
		for i := 0; i+1 < len(t.root.Content); i += 2 {
			if t.root.Content[i].Value == "proxy-groups" {
				at = i
				break
			}
		}
		content := append([]*yaml.Node{}, t.root.Content[:at]...)
		content = append(content, key, &proxies)
		t.root.Content = append(content, t.root.Content[at:]...)
	}
	for _, group := range groups.Content {
		list := mapValue(group, "proxies")
		if list == nil || list.Kind != yaml.SequenceNode {
			continue
		}
		var expanded []*yaml.Node
		for _, item := range list.Content {
			if item.Kind == yaml.ScalarNode && item.Value == mihomoProxyNames {
				for _, p := range kept {
					expanded = append(expanded, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.Name})
				}
				continue
			}
			expanded = append(expanded, item)
		}
		list.Content = expanded
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(t.doc); err != nil {
		return nil, excluded, err
	}
	if err := enc.Close(); err != nil {
		return nil, excluded, err
	}
	return buf.Bytes(), excluded, nil
}
