package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func seedHealthServerAndUpload(t *testing.T, p *testMui, name, agentToken string, facts shared.HealthFacts, scannedAt time.Time, nonce string) shared.Server {
	t.Helper()
	seen := p.app.healthClockNow()
	srv := shared.Server{
		ID: ID(), Name: name, Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.37", FirewallMode: "ufw", LastSeen: &seen,
	}
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision) VALUES($1,$2,$3)`, srv.ID, Marshal(srv), srv.Revision); err != nil {
		t.Fatalf("insert server %s: %v", name, err)
	}
	if _, err := p.store.DB.Exec(`UPDATE mui_servers SET agent_hash=$1,agent_signs=1 WHERE id=$2`, Hash(agentToken), srv.ID); err != nil {
		t.Fatalf("set agent hash: %v", err)
	}
	uploadHealthFactsForServer(t, p, srv.ID, agentToken, facts, scannedAt, nonce)
	return srv
}

func uploadHealthFactsForServer(t *testing.T, p *testMui, serverID, agentToken string, facts shared.HealthFacts, scannedAt time.Time, nonce string) {
	t.Helper()
	if srv, err := p.store.Server(serverID); err == nil {
		seen := p.app.healthClockNow()
		srv.LastSeen = &seen
		if err := p.store.PutServer(srv); err != nil {
			t.Fatalf("refresh lastSeen %s: %v", serverID, err)
		}
	}
	code, body := healthAPICall(p, "POST", "/api/servers/"+serverID+"/health/scan", nil)
	if code != 202 && code != 200 {
		t.Fatalf("queue scan %s: want 202/200, got %d %s", serverID, code, body)
	}
	job, err := p.store.ClaimJob(serverID, true)
	if err != nil || job == nil {
		t.Fatalf("claim health job %s: job=%+v err=%v", serverID, job, err)
	}
	upload := shared.HealthScanUpload{
		JobID:        job.ID,
		FencingToken: job.FencingToken,
		ScannedAt:    scannedAt,
		AgentVersion: "0.6.37",
		Facts:        facts,
	}
	raw, _ := json.Marshal(upload)
	req := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw))
	signHealthAgentRequest(req, serverID, agentToken, raw, nonce)
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("upload health %s: want 200, got %d %s", serverID, rec.Code, rec.Body.String())
	}
}

func cleanPhaseCFacts(now time.Time) shared.HealthFacts {
	refreshed := now.Add(-1 * time.Hour)
	return shared.HealthFacts{
		OSFamily:   "ubuntu",
		OSID:       "ubuntu",
		OSVersion:  "24.04",
		OSPretty:   "Ubuntu 24.04.2 LTS",
		InitSystem: "systemd",
		Patches: &shared.HealthPatchFacts{
			PackageManager:               "apt",
			IndexRefreshedAt:             &refreshed,
			Simulated:                    true,
			RebootChecked:                true,
			RunningKernel:                "6.8.0-51-generic",
			LatestInstalledKernel:        "6.8.0-51-generic",
			AutoUpdateChecked:            true,
			UnattendedUpgradesInstalled:  true,
			APTPeriodicUnattendedUpgrade: "1",
			APTDailyUpgradeTimerState:    "enabled",
		},
		SSH: &shared.HealthSSHFacts{
			Installed: true,
			Global: map[string]string{
				"permitemptypasswords":         "no",
				"passwordauthentication":       "no",
				"kbdinteractiveauthentication": "no",
				"ciphers":                      "chacha20-poly1305@openssh.com",
				"kexalgorithms":                "curve25519-sha256",
				"macs":                         "hmac-sha2-256-etm@openssh.com",
				"maxauthtries":                 "4",
			},
			Root: map[string]string{
				"permitrootlogin":              "prohibit-password",
				"passwordauthentication":       "no",
				"kbdinteractiveauthentication": "no",
			},
			Keys: &shared.HealthSSHKeysFacts{
				Checked: true,
				Keys: []shared.HealthAuthorizedKey{
					{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:TrustedRootKey111", Comment: "admin"},
				},
				TotalKeys: 1,
			},
		},
		Accounts: &shared.HealthAccountFacts{
			PasswdRead:       true,
			ShadowRead:       true,
			SudoersChecked:   true,
			SudoersInstalled: true,
			Users: []shared.HealthPasswdUser{
				{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true},
				{Name: "ubuntu", UID: 1000, Shell: "/bin/bash"},
			},
		},
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			ListenersChecked:   true,
		},
		System: &shared.HealthSystemFacts{
			TimeSyncMethod:   "timedatectl",
			TimeSynchronized: boolPtr(true),
			NTPService:       "active",
			TimeDetail:       "System clock synchronized: yes",
		},
	}
}

func TestHealthIgnoresLifecycleExpiryEscalationAndValidation(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	facts := cleanPhaseCFacts(now)
	// Make ssh.password_auth fail at MEDIUM (no IDS brute-force yet) and patch.auto fail at LOW.
	facts.SSH.Global["passwordauthentication"] = "yes"
	facts.Patches.UnattendedUpgradesInstalled = false
	token := "ignore-test-token"
	srv := seedHealthServerAndUpload(t, p, "srv-ign", token, facts, now, "10000000000000000000000000000001")

	// Baseline: grade should be medium (1 medium, 1 low).
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get health: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeMedium || rep.Counts.Medium != 1 || rep.Counts.Low != 1 || rep.Counts.Ignored != 0 {
		t.Fatalf("initial report unexpected: grade=%s counts=%+v", rep.Grade, rep.Counts)
	}

	// Reject baseline-only checks (ssh.keys and acct.new_login_user).
	for _, forbidden := range []string{"ssh.keys", "acct.new_login_user"} {
		code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
			"checkId": forbidden,
			"reason":  "should not allow",
			"days":    30,
		})
		if code != 400 || !strings.Contains(body, "加入基线") {
			t.Fatalf("ignore %s: want 400 mentioning 加入基线, got %d %s", forbidden, code, body)
		}
	}

	// Reject unknown checkId.
	if code, _ := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId": "fake.check",
		"reason":  "test",
		"days":    30,
	}); code != 400 {
		t.Fatalf("unknown checkId: want 400, got %d", code)
	}

	// Reject ignoring pass / unknown / na checks.
	if code, _ := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.empty_password", // pass
		"reason":        "already passing",
		"days":          30,
		"reportVersion": rep.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 400 {
		t.Fatalf("ignore pass check: want 400, got %d", code)
	}
	// Make sys.agent_version NA (no releaseVersion set) and test rejecting NA.
	if code, _ := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "sys.agent_version", // na
		"reason":        "na check",
		"days":          30,
		"reportVersion": rep.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 400 {
		t.Fatalf("ignore na check: want 400, got %d", code)
	}

	// Reject invalid reason (empty, whitespace/control only, > 200 runes) and invalid days.
	for _, badBody := range []map[string]any{
		{"checkId": "ssh.password_auth", "reason": "   \x1b[31m\t\n  ", "days": 30, "reportVersion": rep.ReportVersion, "ignoreVersion": "r0:none"},
		{"checkId": "ssh.password_auth", "reason": strings.Repeat("测", 201), "days": 30, "reportVersion": rep.ReportVersion, "ignoreVersion": "r0:none"},
		{"checkId": "ssh.password_auth", "reason": "ok", "days": 0, "reportVersion": rep.ReportVersion, "ignoreVersion": "r0:none"},
		{"checkId": "ssh.password_auth", "reason": "ok", "days": 14, "reportVersion": rep.ReportVersion, "ignoreVersion": "r0:none"},
		{"checkId": "ssh.password_auth", "reason": "ok", "days": 999, "reportVersion": rep.ReportVersion, "ignoreVersion": "r0:none"},
	} {
		if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", badBody); code != 400 {
			t.Fatalf("invalid ignore input %+v: want 400, got %d %s", badBody, code, resp)
		}
	}

	// Add valid ignore (omitting days -> defaults to 90 days).
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "跳板机受云安全组白名单保护",
		"reportVersion": rep.ReportVersion,
		"ignoreVersion": "r0:none",
	})
	if code != 200 {
		t.Fatalf("add ignore: want 200, got %d %s", code, body)
	}
	rep = shared.ServerHealthReport{}
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeGood || rep.Counts.Medium != 0 || rep.Counts.Ignored != 1 {
		t.Fatalf("after ignore grade should drop to good: grade=%s counts=%+v", rep.Grade, rep.Counts)
	}
	var passAuthCheck *shared.HealthCheckResult
	for i := range rep.Checks {
		if rep.Checks[i].ID == "ssh.password_auth" {
			passAuthCheck = &rep.Checks[i]
		}
	}
	if passAuthCheck == nil || !passAuthCheck.Ignored || passAuthCheck.Ignore == nil || passAuthCheck.IgnoreExpiredBySeverity {
		t.Fatalf("expected ssh.password_auth ignored with metadata, got %+v", passAuthCheck)
	}
	wantUntil := now.Add(90 * 24 * time.Hour)
	if !passAuthCheck.Ignore.Until.Equal(wantUntil) || passAuthCheck.Ignore.CreatedBy != "admin" {
		t.Fatalf("unexpected ignore metadata: %+v wantUntil=%s", passAuthCheck.Ignore, wantUntil)
	}

	// GET /api/health must also reflect lowered grade without rescan.
	code, overBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview: %d %s", code, overBody)
	}
	var over shared.HealthOverviewResponse
	_ = json.Unmarshal([]byte(overBody), &over)
	if len(over.Servers) != 1 || over.Servers[0].Grade != shared.HealthGradeGood || over.Servers[0].Counts.Ignored != 1 {
		t.Fatalf("overview should exclude ignored check: %+v", over.Servers)
	}

	// Audit log contains server name, check ID, reason, and expiration.
	var auditDetail string
	if err := p.store.DB.QueryRow(`SELECT detail FROM mui_audit WHERE action='health.ignore.add' AND target=$1`, srv.ID).Scan(&auditDetail); err != nil {
		t.Fatalf("load ignore add audit: %v", err)
	}
	for _, want := range []string{"srv-ign", "ssh.password_auth", "跳板机受云安全组白名单保护", wantUntil.Format("2006-01-02")} {
		if !strings.Contains(auditDetail, want) {
			t.Fatalf("audit detail missing %q: %s", want, auditDetail)
		}
	}

	// Advance clock past 90 days (no sleep, no rescan): ignore auto-expires and grade recovers to medium!
	now = now.Add(91 * 24 * time.Hour)
	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get after expiry: %d %s", code, body)
	}
	rep = shared.ServerHealthReport{}
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeMedium || rep.Counts.Medium != 1 || rep.Counts.Ignored != 0 {
		t.Fatalf("expected auto-recovery after expiry: grade=%s counts=%+v", rep.Grade, rep.Counts)
	}
	code, overBody = healthAPICall(p, "GET", "/api/health", nil)
	_ = json.Unmarshal([]byte(overBody), &over)
	if over.Servers[0].Grade != shared.HealthGradeMedium {
		t.Fatalf("overview should auto-recover after expiry: %+v", over.Servers[0])
	}

	// Reset clock back within ignore window and verify severity escalation auto-invalidates ignore!
	now = wantUntil.Add(-48 * time.Hour)
	// Record IDS 24h SSH brute-force failures (>= 10) so rescan escalates ssh.password_auth from medium -> high.
	if err := p.store.AddIDSSSHFails(srv.ID, now.Truncate(time.Hour).UnixMilli(), []shared.IDSSSHFail{{IP: "198.51.100.7", Count: 25}}, now.UnixMilli()); err != nil {
		t.Fatalf("add ids fails: %v", err)
	}
	// Keep index fresh relative to `now` so only ssh.password_auth changes severity.
	refreshed := now.Add(-1 * time.Hour)
	facts.Patches.IndexRefreshedAt = &refreshed
	uploadHealthFactsForServer(t, p, srv.ID, token, facts, now, "10000000000000000000000000000002")

	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	rep = shared.ServerHealthReport{}
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeHigh || rep.Counts.High != 1 || rep.Counts.Ignored != 0 {
		t.Fatalf("severity escalation should invalidate ignore: grade=%s counts=%+v", rep.Grade, rep.Counts)
	}
	passAuthCheck = nil
	for i := range rep.Checks {
		if rep.Checks[i].ID == "ssh.password_auth" {
			passAuthCheck = &rep.Checks[i]
		}
	}
	if passAuthCheck == nil || passAuthCheck.Ignored || !passAuthCheck.IgnoreExpiredBySeverity || passAuthCheck.Ignore == nil || passAuthCheck.Ignore.Version == "" {
		t.Fatalf("expected ignoreExpiredBySeverity=true with ignore version and ignored=false, got %+v", passAuthCheck)
	}

	// Cancel ignore requires matching version, writes audit log, and clears row.
	code, body = healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth?version="+passAuthCheck.Ignore.Version, nil)
	if code != 200 {
		t.Fatalf("delete ignore: %d %s", code, body)
	}
	var rmAudit string
	if err := p.store.DB.QueryRow(`SELECT detail FROM mui_audit WHERE action='health.ignore.remove' AND target=$1`, srv.ID).Scan(&rmAudit); err != nil {
		t.Fatalf("load ignore remove audit: %v", err)
	}
	if !strings.Contains(rmAudit, "srv-ign") || !strings.Contains(rmAudit, "ssh.password_auth") {
		t.Fatalf("unexpected remove audit: %s", rmAudit)
	}

	// Re-add ignore on patch.auto, then delete server -> ignore rows (including tombstones) must be deleted too.
	if code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "patch.auto",
		"reason":        "manual patching",
		"days":          7,
		"reportVersion": rep.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("re-add ignore: %d %s", code, body)
	}
	if s, err := p.store.Server(srv.ID); err == nil {
		s.LastSeen = nil
		_ = p.store.PutServer(s)
	}
	if code, body := healthAPICall(p, "DELETE", "/api/servers/"+srv.ID, nil); code != 200 {
		t.Fatalf("delete server: %d %s", code, body)
	}
	var remaining int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_health_ignores WHERE server_id=$1`, srv.ID).Scan(&remaining)
	if remaining != 0 {
		t.Fatalf("expected 0 ignore rows after server delete, got %d", remaining)
	}
}

func latestHealthReportVersion(t *testing.T, p *testMui, serverID string) string {
	t.Helper()
	code, body := healthAPICall(p, "GET", "/api/servers/"+serverID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report version for %s: %d %s", serverID, code, body)
	}
	var rep shared.ServerHealthReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	return rep.ReportVersion
}

func TestHealthIgnoreRejectsUnknownStatusCheck(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	facts := cleanPhaseCFacts(now)
	facts.Errors = map[string]string{"time_sync": "timedatectl failed"}
	srv := seedHealthServerAndUpload(t, p, "srv-unk", "unk-tok", facts, now, "10000000000000000000000000000009")

	if code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "sys.time_sync",
		"reason":        "trying to ignore unknown",
		"days":          30,
		"reportVersion": latestHealthReportVersion(t, p, srv.ID),
		"ignoreVersion": "r0:none",
	}); code != 400 {
		t.Fatalf("ignoring unknown check: want 400, got %d %s", code, body)
	}
}

func TestHealthPhaseCWriteEndpointsRequireAdminAuth(t *testing.T) {
	p := newTestMui(t)
	unauth := &testMui{app: p.app, store: p.store, handler: p.handler, cookie: nil}
	for _, tc := range [][2]string{
		{"POST", "/api/servers/srv-1/health/ignores"},
		{"DELETE", "/api/servers/srv-1/health/ignores/ssh.password_auth"},
		{"POST", "/api/servers/srv-1/health/baseline"},
		{"POST", "/api/health/scan"},
		{"GET", "/api/health/scan/batch-1"},
		{"GET", "/api/settings/health"},
		{"PUT", "/api/settings/health"},
	} {
		code, _ := healthAPICall(unauth, tc[0], tc[1], map[string]any{})
		if code != 401 {
			t.Fatalf("unauthenticated %s %s: want 401, got %d", tc[0], tc[1], code)
		}
	}
}
