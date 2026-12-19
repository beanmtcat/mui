// Package subconv renders subscription nodes for client software. Every
// format reads the same intermediate model, ProxyNode, built from a
// shared.SubscriptionItem; renderers never see the panel's node or server
// records.
package subconv

import (
	"strings"

	"mui/internal/shared"
)

// ProxyNode holds only what a client configuration needs.
type ProxyNode struct {
	Name string
	// Tag is a stable identifier for references inside one document, such as
	// the sing-box ShadowTLS detour tag.
	Tag  string
	Type string // ss | snell | anytls | socks5, or an unsupported protocol name
	// Active is false for a node that is disabled or not yet live.
	Active bool
	// Server is the published address; empty when the node has none.
	Server   string
	Port     int
	Username string
	Password string

	SS        SSOptions
	Snell     SnellOptions
	TLS       TLSOptions
	ShadowTLS ShadowTLSOptions
}

type SSOptions struct {
	Method string
	// MultiUser is set for SS 2022 passwords of the form "server:user".
	MultiUser bool
}

type SnellOptions struct {
	// Version is the server's Snell version (5 when unset).
	Version int
	Obfs    string
	// UserKey is the per-subscription key older Agents expect, a sing-box
	// extension other clients cannot send.
	UserKey string
	// SingleUser nodes keep their original PSK for every subscription.
	SingleUser bool
}

type TLSOptions struct {
	SNI string
}

// ShadowTLSOptions is set when SNI is not empty (ShadowTLS v3).
type ShadowTLSOptions struct {
	SNI      string
	Password string
}

// Normalize converts one subscription item into the intermediate model.
func Normalize(item shared.SubscriptionItem) ProxyNode {
	n := item.Node
	username := item.Username
	if username == "" {
		username = n.Username
	}
	return ProxyNode{
		Name:     n.Name,
		Tag:      n.ID,
		Type:     n.Protocol,
		Active:   n.Enabled && n.Status == "active",
		Server:   shared.PublishedAddress(item),
		Port:     n.Port,
		Username: username,
		Password: item.Password,
		// Base64 PSKs contain no colon, so one marks an SS 2022 multi-user key.
		SS: SSOptions{Method: n.Method, MultiUser: strings.HasPrefix(n.Method, "2022-blake3-") && strings.Contains(item.Password, ":")},
		Snell: SnellOptions{
			Version:    shared.SnellVersion(n),
			Obfs:       n.Obfs,
			UserKey:    item.UserKey,
			SingleUser: n.SingleUser,
		},
		TLS:       TLSOptions{SNI: n.TLSName},
		ShadowTLS: ShadowTLSOptions{SNI: n.ShadowTLSHost, Password: item.ShadowTLSPassword},
	}
}
