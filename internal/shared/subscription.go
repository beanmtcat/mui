package shared

// SubscriptionItem is one node of a subscription with the credentials resolved
// for that subscription. Package subconv turns items into client formats.
type SubscriptionItem struct {
	Node              Node
	Server            Server
	Password          string
	Username          string
	UserKey           string
	ShadowTLSPassword string
}

func PublishedAddress(item SubscriptionItem) string {
	if item.Node.PublishAddress != "" {
		return item.Node.PublishAddress
	}
	if item.Server.Domain != "" {
		return item.Server.Domain
	}
	if item.Server.IPv4 != "" {
		return item.Server.IPv4
	}
	return item.Server.IPv6
}
