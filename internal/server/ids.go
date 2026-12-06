package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mui/internal/shared"
)

const (
	idsLoginCooldown         = 5 * time.Minute
	idsPortCooldown          = 6 * time.Hour
	idsBruteWindow           = 10 * time.Minute
	idsBruteIPCooldown       = time.Hour
	idsBruteServerBurstCap   = 3
	idsBruteServerBurstSpan  = 10 * time.Minute
	idsMaxFailWindowKeys     = 20000
	idsMaxSuspiciousPerHost  = 128
	idsMaxBaselinePerHost    = 128
	idsMaxEventsReturned     = 100
	idsMaxTopFailIPsReturned = 15
)

type storedIDSState struct {
	LogSource       string                 `json:"logSource,omitempty"`
	BaselinePorts   []shared.IDSListenPort `json:"baselinePorts,omitempty"`
	SuspiciousPorts []shared.IDSListenPort `json:"suspiciousPorts,omitempty"`
	LastLogin       *shared.IDSSSHLogin    `json:"lastLogin,omitempty"`
	LastReportedAt  *time.Time             `json:"lastReportedAt,omitempty"`
}

type idsFailSample struct {
	at    time.Time
	count int64
}

type idsBruteBurst struct {
	windowStart time.Time
	sent        int
	summarized  bool
}

type sshFail24hAgg struct {
	total     int64
	uniqueIPs int
}

func (s *Store) AddIDSSSHFails(serverID string, hourMs int64, fails []shared.IDSSSHFail, nowMs int64) error {
	if len(fails) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range fails {
		if f.IP == "" || f.Count <= 0 {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_ids_ssh_fails(server_id,hour_ms,ip,fail_count,updated_ms) VALUES($1,$2,$3,$4,$5)
			 ON CONFLICT(server_id,hour_ms,ip) DO UPDATE SET fail_count=mui_ids_ssh_fails.fail_count+excluded.fail_count,updated_ms=excluded.updated_ms`,
			serverID, hourMs, f.IP, f.Count, nowMs,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) IDSSSHFailStats24h(now time.Time) (map[string]sshFail24hAgg, error) {
	cutoffMs := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour).UnixMilli()
	rows, err := s.DB.Query(
		`SELECT server_id, COALESCE(SUM(fail_count),0), COUNT(DISTINCT ip) FROM mui_ids_ssh_fails WHERE hour_ms>=$1 GROUP BY server_id`,
		cutoffMs,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]sshFail24hAgg{}
	for rows.Next() {
		var id string
		var agg sshFail24hAgg
		if err := rows.Scan(&id, &agg.total, &agg.uniqueIPs); err != nil {
			return nil, err
		}
		out[id] = agg
	}
	return out, rows.Err()
}

func (s *Store) ServerIDSTopFailIPs24h(serverID string, now time.Time, limit int) ([]shared.IDSSSHFail, int64, int, error) {
	cutoffMs := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour).UnixMilli()
	var total int64
	var unique int
	if err := s.DB.QueryRow(
		`SELECT COALESCE(SUM(fail_count),0), COUNT(DISTINCT ip) FROM mui_ids_ssh_fails WHERE server_id=$1 AND hour_ms>=$2`,
		serverID, cutoffMs,
	).Scan(&total, &unique); err != nil {
		return nil, 0, 0, err
	}
	rows, err := s.DB.Query(
		`SELECT ip, SUM(fail_count) AS c FROM mui_ids_ssh_fails WHERE server_id=$1 AND hour_ms>=$2 GROUP BY ip ORDER BY c DESC, ip ASC LIMIT $3`,
		serverID, cutoffMs, limit,
	)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	out := make([]shared.IDSSSHFail, 0)
	for rows.Next() {
		var item shared.IDSSSHFail
		if err := rows.Scan(&item.IP, &item.Count); err != nil {
			return nil, 0, 0, err
		}
		out = append(out, item)
	}
	return out, total, unique, rows.Err()
}

func (s *Store) ServerIDSRecentIPFails(serverID, ip string, now time.Time) (int64, error) {
	cutoffMs := now.UTC().Truncate(time.Hour).Add(-time.Hour).UnixMilli()
	var total int64
	err := s.DB.QueryRow(
		`SELECT COALESCE(SUM(fail_count),0) FROM mui_ids_ssh_fails WHERE server_id=$1 AND ip=$2 AND hour_ms>=$3`,
		serverID, ip, cutoffMs,
	).Scan(&total)
	return total, err
}

func (s *Store) SaveIDSEvent(ev shared.IDSEvent) error {
	if ev.ID == "" {
		ev.ID = ID()
	}
	_, err := s.DB.Exec(
		`INSERT INTO mui_ids_events(id,server_id,kind,severity,at_ms,ip,username,detail) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		ev.ID, ev.ServerID, ev.Kind, ev.Severity, ev.At.UTC().UnixMilli(), ev.IP, ev.User, ev.Detail,
	)
	return err
}

func (s *Store) ListIDSEvents(serverID string, limit int) ([]shared.IDSEvent, error) {
	rows, err := s.DB.Query(
		`SELECT id,server_id,kind,severity,at_ms,ip,username,detail FROM mui_ids_events WHERE server_id=$1 ORDER BY at_ms DESC, id DESC LIMIT $2`,
		serverID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]shared.IDSEvent, 0)
	for rows.Next() {
		var ev shared.IDSEvent
		var atMs int64
		if err := rows.Scan(&ev.ID, &ev.ServerID, &ev.Kind, &ev.Severity, &atMs, &ev.IP, &ev.User, &ev.Detail); err != nil {
			return nil, err
		}
		ev.At = time.UnixMilli(atMs).UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) LoadIDSState(serverID string) (storedIDSState, error) {
	var raw string
	err := s.DB.QueryRow(`SELECT data FROM mui_ids_state WHERE server_id=$1`, serverID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return storedIDSState{}, nil
	}
	if err != nil {
		return storedIDSState{}, err
	}
	var st storedIDSState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return storedIDSState{}, nil
	}
	return st, nil
}

func (s *Store) LoadAllIDSStates() (map[string]storedIDSState, error) {
	rows, err := s.DB.Query(`SELECT server_id, data FROM mui_ids_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedIDSState{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var st storedIDSState
		if json.Unmarshal([]byte(raw), &st) == nil {
			out[id] = st
		}
	}
	return out, rows.Err()
}

func (s *Store) SaveIDSState(serverID string, st storedIDSState, nowMs int64) error {
	_, err := s.DB.Exec(
		`INSERT INTO mui_ids_state(server_id,data,updated_ms) VALUES($1,$2,$3) ON CONFLICT(server_id) DO UPDATE SET data=excluded.data,updated_ms=excluded.updated_ms`,
		serverID, Marshal(st), nowMs,
	)
	return err
}

func (s *Store) ListIDSAllowedPorts(serverID string) ([]shared.IDSAllowedPort, error) {
	rows, err := s.DB.Query(
		`SELECT proto,port,note,created_ms FROM mui_ids_allowed_ports WHERE server_id=$1 ORDER BY proto ASC, port ASC`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]shared.IDSAllowedPort, 0)
	for rows.Next() {
		var p shared.IDSAllowedPort
		var createdMs int64
		if err := rows.Scan(&p.Proto, &p.Port, &p.Note, &createdMs); err != nil {
			return nil, err
		}
		p.CreatedAt = time.UnixMilli(createdMs).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListAllIDSAllowedPortSets() (map[string]map[int]bool, error) {
	rows, err := s.DB.Query(`SELECT server_id, port FROM mui_ids_allowed_ports WHERE proto='tcp'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[int]bool{}
	for rows.Next() {
		var id string
		var port int
		if err := rows.Scan(&id, &port); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[int]bool{}
		}
		out[id][port] = true
	}
	return out, rows.Err()
}

func (s *Store) PutIDSAllowedPort(serverID, proto string, port int, note string, now time.Time) error {
	_, err := s.DB.Exec(
		`INSERT INTO mui_ids_allowed_ports(server_id,proto,port,note,created_ms) VALUES($1,$2,$3,$4,$5)
		 ON CONFLICT(server_id,proto,port) DO UPDATE SET note=excluded.note,created_ms=excluded.created_ms`,
		serverID, proto, port, note, now.UTC().UnixMilli(),
	)
	return err
}

func (s *Store) DeleteIDSAllowedPort(serverID, proto string, port int) error {
	_, err := s.DB.Exec(`DELETE FROM mui_ids_allowed_ports WHERE server_id=$1 AND proto=$2 AND port=$3`, serverID, proto, port)
	return err
}

func (s *Store) DeleteServerIDSTx(tx *sql.Tx, serverID string) error {
	for _, stmt := range []string{
		`DELETE FROM mui_ids_ssh_fails WHERE server_id=$1`,
		`DELETE FROM mui_ids_events WHERE server_id=$1`,
		`DELETE FROM mui_ids_state WHERE server_id=$1`,
		`DELETE FROM mui_ids_allowed_ports WHERE server_id=$1`,
	} {
		if _, err := tx.Exec(stmt, serverID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) PruneIDSSSHFails(before time.Time) error {
	_, err := s.DB.Exec(`DELETE FROM mui_ids_ssh_fails WHERE hour_ms<$1`, before.UTC().UnixMilli())
	return err
}

func (s *Store) PruneIDSEvents(before time.Time) error {
	_, err := s.DB.Exec(`DELETE FROM mui_ids_events WHERE at_ms<$1`, before.UTC().UnixMilli())
	return err
}

func (a *App) clearServerIDSState(serverID string) {
	a.idsMu.Lock()
	defer a.idsMu.Unlock()
	prefix := serverID + "\x00"
	for k := range a.idsFailWindows {
		if strings.HasPrefix(k, prefix) {
			delete(a.idsFailWindows, k)
		}
	}
	delete(a.idsBruteBursts, serverID)
}

func (a *App) recordIDSFailWindow(serverID, ip string, count int64, now time.Time) int64 {
	a.idsMu.Lock()
	defer a.idsMu.Unlock()
	if a.idsFailWindows == nil {
		a.idsFailWindows = map[string][]idsFailSample{}
	}
	cutoff := now.Add(-idsBruteWindow)
	key := serverID + "\x00" + ip
	if _, exists := a.idsFailWindows[key]; !exists && len(a.idsFailWindows) >= idsMaxFailWindowKeys {
		// Evict expired keys first to bound memory under distributed scan storms.
		for k, samples := range a.idsFailWindows {
			kept := pruneFailSamples(samples, cutoff)
			if len(kept) == 0 {
				delete(a.idsFailWindows, k)
			} else {
				a.idsFailWindows[k] = kept
			}
		}
		if len(a.idsFailWindows) >= idsMaxFailWindowKeys {
			return count
		}
	}
	samples := pruneFailSamples(a.idsFailWindows[key], cutoff)
	if count > 0 {
		samples = append(samples, idsFailSample{at: now, count: count})
	}
	var total int64
	for _, s := range samples {
		total += s.count
	}
	if len(samples) == 0 {
		delete(a.idsFailWindows, key)
	} else {
		a.idsFailWindows[key] = samples
	}
	return total
}

func (a *App) recentIDSFailsForIP(serverID, ip string, now time.Time) int64 {
	windowTotal := a.recordIDSFailWindow(serverID, ip, 0, now)
	if windowTotal > 0 {
		return windowTotal
	}
	// Fallback to DB current/previous hour bucket in case the panel restarted recently.
	dbTotal, err := a.Store.ServerIDSRecentIPFails(serverID, ip, now)
	if err != nil {
		return 0
	}
	return dbTotal
}

func pruneFailSamples(samples []idsFailSample, cutoff time.Time) []idsFailSample {
	if len(samples) == 0 {
		return nil
	}
	keep := 0
	for _, s := range samples {
		if !s.at.Before(cutoff) {
			samples[keep] = s
			keep++
		}
	}
	return samples[:keep]
}

func (a *App) idsCooldownAllow(key string, cooldown time.Duration, now time.Time) bool {
	a.idsCooldownMu.Lock()
	defer a.idsCooldownMu.Unlock()
	nowMs := now.UTC().UnixMilli()
	var updatedMs int64
	err := a.Store.DB.QueryRow(`SELECT updated_ms FROM mui_alert_state WHERE key=$1`, key).Scan(&updatedMs)
	if err == nil && nowMs-updatedMs < cooldown.Milliseconds() {
		return false
	}
	if err := a.Store.putAlertState(key, "sent", nowMs, nowMs); err != nil {
		log.Printf("ids alert state %s: %v", key, err)
	}
	return true
}

func idsIPTrusted(rawIP string, trusted []string) bool {
	if len(trusted) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range trusted {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if prefix, err := netip.ParsePrefix(s); err == nil && prefix.Contains(addr) {
				return true
			}
		} else if target, err := netip.ParseAddr(s); err == nil && target.Unmap() == addr {
			return true
		}
	}
	return false
}

func (a *App) knownServerTCPPorts(server shared.Server) map[int]bool {
	known := map[int]bool{}
	for _, p := range server.SSHPorts {
		if p > 0 {
			known[p] = true
		}
	}
	if nodes, err := a.Store.Nodes(server.ID); err == nil {
		for _, n := range nodes {
			if n.Enabled && !n.Deleting {
				if n.Port > 0 {
					known[n.Port] = true
				}
				if n.SnellPort > 0 {
					known[n.SnellPort] = true
				}
			}
		}
	}
	if forwards, err := a.Store.Forwards(server.ID); err == nil {
		for _, f := range forwards {
			if f.Enabled && !f.Deleting && f.Port > 0 {
				known[f.Port] = true
			}
		}
	}
	if allowed, err := a.Store.ListIDSAllowedPorts(server.ID); err == nil {
		for _, p := range allowed {
			if p.Proto == "tcp" && p.Port > 0 {
				known[p.Port] = true
			}
		}
	}
	return known
}

func sanitizeIDSListenPorts(in []shared.IDSListenPort, maxCount int) []shared.IDSListenPort {
	if len(in) == 0 {
		return nil
	}
	seen := map[int]bool{}
	out := make([]shared.IDSListenPort, 0, min(len(in), maxCount))
	for _, p := range in {
		if p.Port < 1 || p.Port > 65535 || seen[p.Port] {
			continue
		}
		seen[p.Port] = true
		addr := shared.SanitizeIDSField(p.Address, 64)
		if addr == "" {
			addr = "*"
		}
		proc := shared.SanitizeIDSField(p.Process, 64)
		pid := p.PID
		if pid < 0 {
			pid = 0
		}
		out = append(out, shared.IDSListenPort{
			Proto:   "tcp",
			Address: addr,
			Port:    p.Port,
			Process: proc,
			PID:     pid,
		})
		if len(out) >= maxCount {
			break
		}
	}
	slices.SortFunc(out, func(a, b shared.IDSListenPort) int { return a.Port - b.Port })
	return out
}

func formatListenPortBrief(p shared.IDSListenPort) string {
	s := fmt.Sprintf("tcp/%d（%s", p.Port, p.Address)
	if p.Process != "" {
		s += "，进程 " + p.Process
		if p.PID > 0 {
			s += fmt.Sprintf(" PID %d", p.PID)
		}
	}
	s += "）"
	return s
}

func (a *App) notifyHostSecurity(key, title, serverLabel, ip, detail string, at time.Time) {
	var b strings.Builder
	b.WriteString("[MUI] ")
	b.WriteString(title)
	b.WriteString("\n服务器：")
	b.WriteString(serverLabel)
	if ip != "" {
		b.WriteString("\n来源 IP：")
		b.WriteString(ip)
	}
	if detail != "" {
		b.WriteString("\n说明：")
		b.WriteString(detail)
	}
	b.WriteString("\n时间：")
	b.WriteString(formatAlertTime(at))
	a.notify("hostSecurity", key, b.String())
}

func idsBruteForceThreshold(hostSec TelegramHostSecurityEvent) int64 {
	threshold := int64(hostSec.BruteForceThreshold)
	if threshold < 3 {
		return 10
	}
	return threshold
}

// agentIDS handles POST /agent/ids without acquiring lockServer or touching
// mui_servers documents, keeping host IDS isolated from heartbeats and jobs.
func (a *App) agentIDS(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Agent-Signature") == "" {
		errorJSON(w, 401, "agent signature required")
		return
	}
	serverID := r.Header.Get("X-Server-ID")
	var in shared.IDSReport
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.SSHLogins) > 50 || len(in.SSHFails) > 100 || len(in.BaselinePorts) > 128 || len(in.SuspiciousPorts) > 50 {
		errorJSON(w, 400, "ids batch too large")
		return
	}
	server, err := a.Store.Server(serverID)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	if server.Status == "revoked" {
		errorJSON(w, http.StatusGone, "agent credential revoked; stop contacting this panel")
		return
	}
	if shared.NoAgentManaged(server) {
		errorJSON(w, 403, "该服务器不接收在线上报")
		return
	}

	now := a.nowMonitorUTC()
	nowMs := now.UnixMilli()
	hourMs := now.Truncate(time.Hour).UnixMilli()
	serverLabel := formatAlertServer(server)

	tgStored, err := a.Store.loadStoredTelegramSettings()
	if err != nil {
		log.Printf("ids load telegram settings: %v", err)
		tgStored = defaultStoredTelegramSettings()
	}
	hostSec := tgStored.Events.HostSecurity
	threshold := idsBruteForceThreshold(hostSec)

	// 1. Process SSH failures FIRST so failures in the same batch are counted
	// before checking whether a subsequent login is a suspected compromise.
	cleanFails := make([]shared.IDSSSHFail, 0, len(in.SSHFails))
	failAgg := map[string]int64{}
	for _, f := range in.SSHFails {
		ip := shared.NormalizeIDSIP(f.IP)
		if ip == "" || f.Count <= 0 {
			continue
		}
		if f.Count > 100000 {
			f.Count = 100000
		}
		failAgg[ip] += f.Count
	}
	for ip, count := range failAgg {
		cleanFails = append(cleanFails, shared.IDSSSHFail{IP: ip, Count: count})
	}
	slices.SortFunc(cleanFails, func(x, y shared.IDSSSHFail) int {
		if x.Count != y.Count {
			if x.Count > y.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(x.IP, y.IP)
	})

	if len(cleanFails) > 0 {
		if err := a.Store.AddIDSSSHFails(serverID, hourMs, cleanFails, nowMs); err != nil {
			log.Printf("ids save ssh fails %s: %v", serverID, err)
		}
		for _, f := range cleanFails {
			winCount := a.recordIDSFailWindow(serverID, f.IP, f.Count, now)
			// Brute-force push is OFF by default; only notify when explicitly opted in.
			if hostSec.BruteForceNotify && winCount >= threshold {
				cooldownKey := fmt.Sprintf("ids:brute:%s:%s", serverID, f.IP)
				if a.idsCooldownAllow(cooldownKey, idsBruteIPCooldown, now) {
					detail := fmt.Sprintf("10 分钟内 SSH 登录失败 %d 次（阈值 %d 次）", winCount, threshold)
					_ = a.Store.SaveIDSEvent(shared.IDSEvent{
						ServerID: serverID,
						Kind:     "ssh_bruteforce",
						Severity: "warn",
						At:       now,
						IP:       f.IP,
						Detail:   detail,
					})
					a.maybeNotifyBruteForce(serverID, serverLabel, f.IP, detail, now)
				}
			}
		}
	}

	// Load current persisted IDS state for this server.
	st, err := a.Store.LoadIDSState(serverID)
	if err != nil {
		log.Printf("ids load state %s: %v", serverID, err)
	}
	if src := shared.SanitizeIDSField(in.LogSource, 64); src != "" {
		st.LogSource = src
	}
	t := now
	st.LastReportedAt = &t

	// 2. Process SSH successful logins.
	type loginGroupKey struct{ user, ip string }
	type loginGroup struct {
		login      shared.IDSSSHLogin
		count      int
		trusted    bool
		compromise bool
		failCount  int64
	}
	var loginOrder []loginGroupKey
	loginGroups := map[loginGroupKey]*loginGroup{}

	for _, rawLogin := range in.SSHLogins {
		ip := shared.NormalizeIDSIP(rawLogin.IP)
		if ip == "" {
			continue
		}
		user := shared.SanitizeIDSField(rawLogin.User, 64)
		if user == "" {
			user = "(unknown)"
		}
		method := shared.SanitizeIDSField(rawLogin.Method, 32)
		if method == "" {
			method = "unknown"
		}
		at := rawLogin.At.UTC()
		if at.IsZero() || at.After(now.Add(10*time.Minute)) || at.Before(now.Add(-24*time.Hour)) {
			at = now
		}
		clean := shared.IDSSSHLogin{At: at, User: user, IP: ip, Method: method}
		st.LastLogin = &clean

		trusted := idsIPTrusted(ip, hostSec.TrustedIPs)
		recentFails := a.recentIDSFailsForIP(serverID, ip, now)
		isCompromise := !trusted && recentFails >= threshold

		gk := loginGroupKey{user: user, ip: ip}
		grp, exists := loginGroups[gk]
		if !exists {
			grp = &loginGroup{login: clean, trusted: trusted, compromise: isCompromise, failCount: recentFails}
			loginGroups[gk] = grp
			loginOrder = append(loginOrder, gk)
		} else {
			if clean.At.After(grp.login.At) {
				grp.login = clean
			}
			if isCompromise {
				grp.compromise = true
				if recentFails > grp.failCount {
					grp.failCount = recentFails
				}
			}
		}
		grp.count++
	}

	for _, gk := range loginOrder {
		grp := loginGroups[gk]
		l := grp.login
		countNote := ""
		if grp.count > 1 {
			countNote = fmt.Sprintf("，同批次 %d 次", grp.count)
		}
		if grp.compromise {
			detail := fmt.Sprintf("用户 %s（%s 认证%s），此前失败 %d 次后登录成功，请立即核查", l.User, l.Method, countNote, grp.failCount)
			_ = a.Store.SaveIDSEvent(shared.IDSEvent{
				ServerID: serverID,
				Kind:     "ssh_compromise",
				Severity: "critical",
				At:       l.At,
				IP:       l.IP,
				User:     l.User,
				Detail:   detail,
			})
			// Immediate critical alert: bypasses normal login cooldown.
			a.notifyHostSecurity(
				fmt.Sprintf("ids:compromise:%s:%s:%s", serverID, l.User, l.IP),
				"【高危】疑似 SSH 暴力破解成功",
				serverLabel,
				l.IP,
				detail,
				l.At,
			)
			continue
		}
		if grp.trusted {
			// Trusted IP: record normally, do not push notification.
			detail := fmt.Sprintf("用户 %s（%s 认证%s，可信 IP 未推送）", l.User, l.Method, countNote)
			_ = a.Store.SaveIDSEvent(shared.IDSEvent{
				ServerID: serverID,
				Kind:     "ssh_login",
				Severity: "info",
				At:       l.At,
				IP:       l.IP,
				User:     l.User,
				Detail:   detail,
			})
			continue
		}
		detail := fmt.Sprintf("用户 %s（%s 认证%s）", l.User, l.Method, countNote)
		_ = a.Store.SaveIDSEvent(shared.IDSEvent{
			ServerID: serverID,
			Kind:     "ssh_login",
			Severity: "info",
			At:       l.At,
			IP:       l.IP,
			User:     l.User,
			Detail:   detail,
		})
		cooldownKey := fmt.Sprintf("ids:login:%s:%s:%s", serverID, l.User, l.IP)
		if a.idsCooldownAllow(cooldownKey, idsLoginCooldown, now) {
			a.notifyHostSecurity(cooldownKey, "主机安全：SSH 登录成功", serverLabel, l.IP, detail, l.At)
		}
	}

	// 3. Process baseline ports and newly discovered suspicious listening ports.
	knownPorts := a.knownServerTCPPorts(server)
	if in.BaselineReported {
		cleanedBaseline := sanitizeIDSListenPorts(in.BaselinePorts, idsMaxBaselinePerHost)
		filteredBaseline := make([]shared.IDSListenPort, 0, len(cleanedBaseline))
		for _, p := range cleanedBaseline {
			if !knownPorts[p.Port] {
				filteredBaseline = append(filteredBaseline, p)
			}
		}
		st.BaselinePorts = filteredBaseline
	}

	cleanSuspicious := sanitizeIDSListenPorts(in.SuspiciousPorts, idsMaxSuspiciousPerHost)
	existingSusp := map[int]shared.IDSListenPort{}
	for _, p := range st.SuspiciousPorts {
		if !knownPorts[p.Port] {
			existingSusp[p.Port] = p
		}
	}
	var toNotifyPorts []shared.IDSListenPort
	for _, p := range cleanSuspicious {
		if knownPorts[p.Port] {
			continue
		}
		existingSusp[p.Port] = p
		detail := fmt.Sprintf("发现新增对外监听端口 %s，不属于面板节点、转发或 SSH", formatListenPortBrief(p))
		_ = a.Store.SaveIDSEvent(shared.IDSEvent{
			ServerID: serverID,
			Kind:     "suspicious_port",
			Severity: "warn",
			At:       now,
			Detail:   detail,
		})
		cooldownKey := fmt.Sprintf("ids:port:%s:%s:%d", serverID, p.Proto, p.Port)
		if a.idsCooldownAllow(cooldownKey, idsPortCooldown, now) {
			toNotifyPorts = append(toNotifyPorts, p)
		}
	}
	st.SuspiciousPorts = make([]shared.IDSListenPort, 0, len(existingSusp))
	for _, p := range existingSusp {
		st.SuspiciousPorts = append(st.SuspiciousPorts, p)
	}
	slices.SortFunc(st.SuspiciousPorts, func(x, y shared.IDSListenPort) int { return x.Port - y.Port })
	if len(st.SuspiciousPorts) > idsMaxSuspiciousPerHost {
		st.SuspiciousPorts = st.SuspiciousPorts[:idsMaxSuspiciousPerHost]
	}

	if len(toNotifyPorts) > 0 {
		parts := make([]string, 0, len(toNotifyPorts))
		for _, p := range toNotifyPorts {
			parts = append(parts, formatListenPortBrief(p))
		}
		detail := "新增对外监听：" + strings.Join(parts, "、") + "，不属于面板节点、转发或 SSH（如属正常业务可在后台标记为正常）"
		a.notifyHostSecurity(
			fmt.Sprintf("ids:port:%s:%d", serverID, toNotifyPorts[0].Port),
			"主机安全：发现可疑监听端口",
			serverLabel,
			"",
			detail,
			now,
		)
	}

	if err := a.Store.SaveIDSState(serverID, st, nowMs); err != nil {
		log.Printf("ids save state %s: %v", serverID, err)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) maybeNotifyBruteForce(serverID, serverLabel, ip, detail string, now time.Time) {
	a.idsMu.Lock()
	if a.idsBruteBursts == nil {
		a.idsBruteBursts = map[string]idsBruteBurst{}
	}
	b := a.idsBruteBursts[serverID]
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= idsBruteServerBurstSpan {
		b = idsBruteBurst{windowStart: now}
	}
	sendIndividual := false
	sendSummary := false
	if b.sent < idsBruteServerBurstCap {
		b.sent++
		sendIndividual = true
	} else if !b.summarized {
		b.summarized = true
		sendSummary = true
	}
	a.idsBruteBursts[serverID] = b
	a.idsMu.Unlock()

	if sendIndividual {
		a.notifyHostSecurity(fmt.Sprintf("ids:brute:%s:%s", serverID, ip), "主机安全：SSH 暴力破解", serverLabel, ip, detail, now)
	} else if sendSummary {
		a.notifyHostSecurity(
			fmt.Sprintf("ids:brute-summary:%s", serverID),
			"主机安全：SSH 暴力破解频发（已限流汇总）",
			serverLabel,
			"",
			"10 分钟内有多个来源 IP 达到暴力破解阈值，后续同类推送已临时折叠，请在后台「主机安全」查看 24 小时统计",
			now,
		)
	}
}

func (a *App) buildServerIDSDetail(server shared.Server, now time.Time) (shared.ServerIDSDetail, error) {
	topIPs, total24h, unique24h, err := a.Store.ServerIDSTopFailIPs24h(server.ID, now, idsMaxTopFailIPsReturned)
	if err != nil {
		return shared.ServerIDSDetail{}, err
	}
	st, err := a.Store.LoadIDSState(server.ID)
	if err != nil {
		return shared.ServerIDSDetail{}, err
	}
	allowed, err := a.Store.ListIDSAllowedPorts(server.ID)
	if err != nil {
		return shared.ServerIDSDetail{}, err
	}
	events, err := a.Store.ListIDSEvents(server.ID, idsMaxEventsReturned)
	if err != nil {
		return shared.ServerIDSDetail{}, err
	}
	known := a.knownServerTCPPorts(server)
	susp := make([]shared.IDSListenPort, 0, len(st.SuspiciousPorts))
	for _, p := range st.SuspiciousPorts {
		if !known[p.Port] {
			susp = append(susp, p)
		}
	}
	baseline := st.BaselinePorts
	if baseline == nil {
		baseline = []shared.IDSListenPort{}
	}
	return shared.ServerIDSDetail{
		SSHFails24h:     total24h,
		SSHUniqueIPs24h: unique24h,
		TopFailIPs:      topIPs,
		BaselinePorts:   baseline,
		AllowedPorts:    allowed,
		SuspiciousPorts: susp,
		Events:          events,
		LogSource:       st.LogSource,
		LastReportedAt:  st.LastReportedAt,
	}, nil
}

func (a *App) serverIDSDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) {
		errorJSON(w, 400, "服务器 ID 无效")
		return
	}
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	detail, err := a.buildServerIDSDetail(server, a.nowMonitorUTC())
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, detail)
}

func (a *App) serverIDSAllowedPorts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) {
		errorJSON(w, 400, "服务器 ID 无效")
		return
	}
	server, err := a.Store.Server(id)
	if err != nil {
		errorJSON(w, 404, "服务器不存在")
		return
	}
	now := a.nowMonitorUTC()

	if r.Method == http.MethodPost {
		var in struct {
			Proto string `json:"proto"`
			Port  int    `json:"port"`
			Note  string `json:"note"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		proto := strings.ToLower(strings.TrimSpace(in.Proto))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" {
			errorJSON(w, 400, "协议仅支持 tcp")
			return
		}
		if in.Port < 1 || in.Port > 65535 {
			errorJSON(w, 400, "端口需在 1–65535 之间")
			return
		}
		note := shared.SanitizeIDSField(in.Note, 120)
		if utf8.RuneCountInString(note) > 120 {
			errorJSON(w, 400, "备注不能超过 120 个字符")
			return
		}
		if err := a.Store.PutIDSAllowedPort(id, proto, in.Port, note, now); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		// Immediately remove from stored suspicious ports so summary/UI clears cleanly.
		if st, loadErr := a.Store.LoadIDSState(id); loadErr == nil {
			filtered := st.SuspiciousPorts[:0]
			for _, p := range st.SuspiciousPorts {
				if !(p.Proto == proto && p.Port == in.Port) {
					filtered = append(filtered, p)
				}
			}
			st.SuspiciousPorts = filtered
			_ = a.Store.SaveIDSState(id, st, now.UnixMilli())
		}
		a.Store.Audit("ids.port.allow", id, fmt.Sprintf("%s %s/%d %s", server.Name, proto, in.Port, note))
		detail, err := a.buildServerIDSDetail(server, now)
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, detail)
		return
	}

	if r.Method == http.MethodDelete {
		proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
		if proto == "" {
			proto = "tcp"
		}
		port, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("port")))
		if proto != "tcp" || err != nil || port < 1 || port > 65535 {
			errorJSON(w, 400, "端口参数无效")
			return
		}
		if err := a.Store.DeleteIDSAllowedPort(id, proto, port); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		a.Store.Audit("ids.port.unallow", id, fmt.Sprintf("%s %s/%d", server.Name, proto, port))
		detail, err := a.buildServerIDSDetail(server, now)
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, detail)
		return
	}

	errorJSON(w, 405, "method not allowed")
}

// attachServerIDSSummaries enriches GET /api/servers rows with 24h SSH failure
// totals, unique source IP counts, and unacknowledged suspicious port counts.
func (a *App) attachServerIDSSummaries(list []shared.Server, now time.Time) {
	failMap, err := a.Store.IDSSSHFailStats24h(now)
	if err != nil {
		log.Printf("ids load 24h fail stats: %v", err)
		failMap = nil
	}
	stateMap, err := a.Store.LoadAllIDSStates()
	if err != nil {
		log.Printf("ids load states: %v", err)
		stateMap = nil
	}
	allowedMap, err := a.Store.ListAllIDSAllowedPortSets()
	if err != nil {
		log.Printf("ids load allowed ports: %v", err)
		allowedMap = nil
	}
	managedPortsByServer := map[string]map[int]bool{}
	addManaged := func(serverID string, port int) {
		if port <= 0 {
			return
		}
		if managedPortsByServer[serverID] == nil {
			managedPortsByServer[serverID] = map[int]bool{}
		}
		managedPortsByServer[serverID][port] = true
	}
	if allNodes, err := a.Store.Nodes(""); err == nil {
		for _, n := range allNodes {
			if n.Enabled && !n.Deleting {
				addManaged(n.ServerID, n.Port)
				addManaged(n.ServerID, n.SnellPort)
			}
		}
	}
	if allForwards, err := a.Store.Forwards(""); err == nil {
		for _, f := range allForwards {
			if f.Enabled && !f.Deleting {
				addManaged(f.ServerID, f.Port)
			}
		}
	}
	for i := range list {
		id := list[i].ID
		agg := failMap[id]
		st, hasState := stateMap[id]
		allowed := allowedMap[id]
		managed := managedPortsByServer[id]
		sshSet := map[int]bool{}
		for _, p := range list[i].SSHPorts {
			sshSet[p] = true
		}
		suspCount := 0
		if hasState && len(st.SuspiciousPorts) > 0 {
			for _, p := range st.SuspiciousPorts {
				if !allowed[p.Port] && !managed[p.Port] && !sshSet[p.Port] {
					suspCount++
				}
			}
		}
		if agg.total == 0 && suspCount == 0 && (!hasState || (st.LastLogin == nil && st.LastReportedAt == nil)) {
			continue
		}
		list[i].IDSSummary = &shared.ServerIDSSummary{
			SSHFails24h:         agg.total,
			SSHUniqueIPs24h:     agg.uniqueIPs,
			SuspiciousPortCount: suspCount,
			LastLogin:           st.LastLogin,
			LastReportedAt:      st.LastReportedAt,
		}
	}
}
