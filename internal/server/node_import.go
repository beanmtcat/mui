package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mui/internal/shared"
	"mui/internal/shared/subconv"
)

// Line results of a paste import, as the preview shows them.
const (
	importCreate      = "create"
	importDuplicate   = "duplicate"
	importUnsupported = "unsupported"
	importInvalid     = "invalid"
)

type importLineView struct {
	Line      int    `json:"line"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	Scheme    string `json:"scheme,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Method    string `json:"method,omitempty"`
	Name      string `json:"name,omitempty"`
	Address   string `json:"address,omitempty"`
	Port      int    `json:"port,omitempty"`
	ServerKey string `json:"serverKey,omitempty"`
}

// importServerView is a server the import puts nodes on: an existing
// external server (ID set) or one it will create, keyed by its address.
type importServerView struct {
	Key     string `json:"key"`
	ID      string `json:"id,omitempty"`
	New     bool   `json:"new"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Address string `json:"address"`
}

type importServerOverride struct {
	Name    string `json:"name"`
	Country string `json:"country"`
}

type importPlan struct {
	Lines   []importLineView   `json:"lines"`
	Servers []importServerView `json:"servers"`

	servers   map[string]*importServerView
	nodes     map[int]shared.Node // by line, for create lines
	passwords map[int]string
}

func importKey(host string, port int, protocol string) string {
	return host + "\x00" + strconv.Itoa(port) + "\x00" + protocol
}

// planNodeImport parses text and decides, without writing anything, what an
// import would do with each line. overrides rename new servers; selected,
// when not nil, limits which lines are validated as part of the batch, so an
// unticked line cannot block the ticked ones with a port conflict.
func (a *App) planNodeImport(text string, overrides map[string]importServerOverride, selected map[int]bool) (*importPlan, error) {
	links, err := subconv.ParseShareLinks(text)
	if err != nil {
		return nil, err
	}
	servers, err := a.Store.Servers()
	if err != nil {
		return nil, err
	}
	nodes, err := a.Store.Nodes("")
	if err != nil {
		return nil, err
	}
	serverByID := make(map[string]shared.Server, len(servers))
	external := map[string]shared.Server{} // address -> first external server with it
	for _, s := range servers {
		serverByID[s.ID] = s
		if !shared.ExternalManaged(s) {
			continue
		}
		for _, addr := range []string{s.IPv4, s.IPv6, s.Domain} {
			if host, ok := subconv.NormalizeImportHost(addr); ok {
				if _, seen := external[host]; !seen {
					external[host] = s
				}
			}
		}
	}
	existing := map[string]bool{}
	// Multiple addresses can resolve to one existing server. All of its
	// listeners share a port namespace, including new ones in this batch.
	occupied := map[string][]shared.Node{}
	for _, n := range nodes {
		occupied[n.ServerID] = append(occupied[n.ServerID], n)
		if src := n.MigratingFromServerID; src != "" && src != n.ServerID && !n.Deleting {
			occupied[src] = append(occupied[src], restoreMigratingNodeForSource(n, src))
		}
		host, ok := subconv.NormalizeImportHost(shared.PublishedAddress(shared.SubscriptionItem{Node: n, Server: serverByID[n.ServerID]}))
		if ok {
			existing[importKey(host, n.Port, n.Protocol)] = true
		}
	}

	plan := &importPlan{Lines: []importLineView{}, Servers: []importServerView{}, servers: map[string]*importServerView{}, nodes: map[int]shared.Node{}, passwords: map[int]string{}}
	seen := map[string]int{} // import key -> first line
	for _, l := range links {
		view := importLineView{Line: l.Line, Scheme: l.Scheme, Protocol: l.Protocol, Method: l.Method, Name: l.Name, Port: l.Port, Reason: l.Reason}
		if l.Host != "" {
			view.Address = l.Host
		}
		switch l.Status {
		case subconv.ImportUnsupported:
			view.Status = importUnsupported
			plan.Lines = append(plan.Lines, view)
			continue
		case subconv.ImportInvalid:
			view.Status = importInvalid
			plan.Lines = append(plan.Lines, view)
			continue
		}
		key := importKey(l.Host, l.Port, l.Protocol)
		if existing[key] {
			view.Status, view.Reason = importDuplicate, "已存在，将跳过"
			plan.Lines = append(plan.Lines, view)
			continue
		}
		inBatch := selected == nil || selected[l.Line]
		if first, ok := seen[key]; ok {
			view.Status, view.Reason = importDuplicate, fmt.Sprintf("与第 %d 行重复，将跳过", first)
			plan.Lines = append(plan.Lines, view)
			continue
		}
		if inBatch {
			seen[key] = l.Line
		}

		sv := plan.server(l, external, overrides)
		view.ServerKey = sv.Key
		target := importTargetServer(sv)
		if sv.ID != "" {
			target = serverByID[sv.ID]
		}
		n := importNode(l, target.ID)
		if _, err := a.validateNodeCreate(target, &n, occupied[target.ID]); err != nil {
			view.Status, view.Reason = importInvalid, err.Error()
		} else if err := validateExternalNodeCredentials(n, l.Password, ""); err != nil {
			view.Status, view.Reason = importInvalid, err.Error()
		} else if err := validatePassword(n, l.Password); err != nil {
			view.Status, view.Reason = importInvalid, err.Error()
		} else {
			view.Status = importCreate
			if inBatch {
				occupied[target.ID] = append(occupied[target.ID], n)
			}
			plan.nodes[l.Line], plan.passwords[l.Line] = n, l.Password
		}
		plan.Lines = append(plan.Lines, view)
	}
	// Only servers that receive at least one importable line are shown, in
	// the order their first line appears.
	listed := map[string]bool{}
	for i, l := range plan.Lines {
		if l.Status != importCreate {
			plan.Lines[i].ServerKey = ""
			continue
		}
		if !listed[l.ServerKey] {
			listed[l.ServerKey] = true
			plan.Servers = append(plan.Servers, *plan.servers[l.ServerKey])
		}
	}
	return plan, nil
}

// server returns the server line l goes to, adding it to the plan on first
// use. Only external servers are reused; any other server with the same
// address is ignored and a new external server is planned instead.
func (p *importPlan) server(l subconv.ImportedLink, external map[string]shared.Server, overrides map[string]importServerOverride) *importServerView {
	key := "addr:" + l.Host
	if sv := p.servers[key]; sv != nil {
		return sv
	}
	sv := &importServerView{Key: key, Address: l.Host}
	if s, ok := external[l.Host]; ok {
		sv.ID, sv.Name, sv.Country = s.ID, s.Name, s.Country
	} else {
		sv.New = true
		sv.Country = subconv.DetectRegion(l.Name)
		sv.Name = l.Host
		if sv.Country != "" {
			label := subconv.RegionLabel(sv.Country)
			if label == "" {
				label = sv.Country
			}
			sv.Name = label + " " + l.Host
		}
		if o, ok := overrides[key]; ok {
			sv.Name = strings.TrimSpace(o.Name)
			sv.Country = strings.ToUpper(strings.TrimSpace(o.Country))
		}
	}
	p.servers[key] = sv
	return sv
}

func importTargetServer(sv *importServerView) shared.Server {
	s := shared.Server{
		ID: sv.Key, Name: sv.Name, Country: sv.Country, Roles: []string{shared.RoleExit},
		Status: "pending", UFWStatus: "unknown", FirewallMode: "manual", ManagementMode: "external",
	}
	if ip, err := netip.ParseAddr(sv.Address); err == nil {
		if ip.Is4() {
			s.IPv4 = sv.Address
		} else {
			s.IPv6 = sv.Address
		}
	} else {
		s.Domain = sv.Address
	}
	return s
}

func importNode(l subconv.ImportedLink, serverID string) shared.Node {
	// A placeholder ID: PortConflict ignores a pair with equal IDs, so nodes of
	// one batch must not share the empty ID. The real ID is set on import.
	n := shared.Node{
		ID: "import-" + strconv.Itoa(l.Line), ServerID: serverID, Name: l.Name, Protocol: l.Protocol, Port: l.Port, Listen: "0.0.0.0",
		PublishAddress: l.Host, Direct: true, Enabled: true, SingleUser: true, Status: "pending",
	}
	switch l.Protocol {
	case "ss":
		n.Method = l.Method
	case "socks5":
		n.Username = l.Username
	case "anytls":
		n.TLSName = l.SNI
	}
	policy, sources, _ := shared.NormalizeAdminFirewallAccess(n.FirewallPolicy, n.FirewallSources)
	n.FirewallPolicy, n.FirewallSources = policy, sources
	return n
}

func validateImportServer(sv importServerView) error {
	if strings.TrimSpace(sv.Name) == "" || utf8.RuneCountInString(sv.Name) > 100 {
		return fmt.Errorf("服务器 %s 的名称不能为空且不能超过 100 字", sv.Address)
	}
	if len(sv.Country) != 2 || sv.Country[0] < 'A' || sv.Country[0] > 'Z' || sv.Country[1] < 'A' || sv.Country[1] > 'Z' {
		return fmt.Errorf("请为服务器 %s 填写两位国家代码", sv.Address)
	}
	return nil
}

func (a *App) nodeImportParse(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text string `json:"text"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	plan, err := a.planNodeImport(in.Text, nil, nil)
	if err != nil {
		importError(w, err)
		return
	}
	writeJSON(w, 200, plan)
}

func importError(w http.ResponseWriter, err error) {
	if errors.Is(err, subconv.ErrImportTooLarge) || errors.Is(err, subconv.ErrImportTooMany) || errors.Is(err, subconv.ErrImportEmpty) || strings.Contains(err.Error(), "UTF-8") {
		errorJSON(w, 400, err.Error())
		return
	}
	errorJSON(w, 500, err.Error())
}

// nodeImport re-plans the pasted text on the server and creates the ticked
// lines. Any ticked line that no longer validates aborts the whole import:
// nothing is written and every failing line is reported.
func (a *App) nodeImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text    string                          `json:"text"`
		Lines   []int                           `json:"lines"`
		Servers map[string]importServerOverride `json:"servers"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Lines) == 0 {
		errorJSON(w, 400, "请至少勾选一个要导入的节点")
		return
	}
	if len(in.Lines) > subconv.MaxImportLines || len(in.Servers) > subconv.MaxImportLines {
		errorJSON(w, 400, "导入条目过多")
		return
	}
	selected := make(map[int]bool, len(in.Lines))
	for _, line := range in.Lines {
		selected[line] = true
	}
	a.externalNodeMu.Lock()
	defer a.externalNodeMu.Unlock()
	plan, err := a.planNodeImport(in.Text, in.Servers, selected)
	if err != nil {
		importError(w, err)
		return
	}
	failed, create := []importLineView{}, []importLineView{}
	for _, l := range plan.Lines {
		if !selected[l.Line] {
			continue
		}
		delete(selected, l.Line)
		if l.Status == importCreate {
			create = append(create, l)
		} else {
			failed = append(failed, l)
		}
	}
	for line := range selected {
		failed = append(failed, importLineView{Line: line, Status: importInvalid, Reason: "未找到该行，请重新解析"})
	}
	sort.Slice(failed, func(i, j int) bool { return failed[i].Line < failed[j].Line })
	newServers := map[string]shared.Server{}
	checked := map[string]bool{}
	serverErrors := []string{}
	for _, l := range create {
		sv := plan.servers[l.ServerKey]
		if !sv.New || checked[sv.Key] {
			continue
		}
		checked[sv.Key] = true
		s := importTargetServer(sv)
		s.ID = ID()
		if err := validateImportServer(*sv); err != nil {
			serverErrors = append(serverErrors, err.Error())
		} else if err := validateManagement(s); err != nil {
			serverErrors = append(serverErrors, err.Error())
		} else {
			newServers[sv.Key] = s
		}
	}
	if len(failed) > 0 || len(serverErrors) > 0 {
		details := append([]string{}, serverErrors...)
		for _, l := range failed {
			details = append(details, fmt.Sprintf("第 %d 行：%s", l.Line, l.Reason))
		}
		writeJSON(w, 409, map[string]any{"error": "导入未执行，未写入任何服务器或节点。" + strings.Join(details, "；"), "failed": failed, "serverErrors": serverErrors})
		return
	}
	tx, err := a.Store.DB.Begin()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	keys := make([]string, 0, len(newServers))
	for k := range newServers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	createdServers := []shared.Server{}
	for _, k := range keys {
		s := newServers[k]
		if _, err := tx.Exec(`INSERT INTO mui_servers(id,data,enroll_hash,enroll_expires) VALUES($1,$2,$3,$4)`, s.ID, Marshal(s), "", 0); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		createdServers = append(createdServers, s)
	}
	createdNodes := []shared.Node{}
	now := time.Now()
	for _, l := range create {
		n := plan.nodes[l.Line]
		if s, ok := newServers[l.ServerKey]; ok {
			n.ServerID = s.ID
		}
		n.ID, n.CreatedAt = ID(), now
		if err := a.Store.PutNodeWithShadowTLSTx(tx, n, plan.passwords[l.Line], ""); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		createdNodes = append(createdNodes, n)
	}
	if err := tx.Commit(); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if len(createdServers) > 0 {
		a.invalidatePublicStatusSnapshot()
	}
	a.auditRequest(r, "node.import", "", fmt.Sprintf("导入 %d 个外部节点，新建 %d 台服务器", len(createdNodes), len(createdServers)))
	writeJSON(w, 201, map[string]any{"servers": createdServers, "nodes": createdNodes, "skipped": []importLineView{}})
}
