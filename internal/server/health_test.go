package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func signHealthAgentRequest(req *http.Request, serverID, token string, body []byte, nonce string) {
	ts := fmt.Sprintf("%d", time.Now().Unix())
	sum := sha256.Sum256(body)
	msg := req.Method + "\n" + req.URL.Path + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])
	key, _ := hex.DecodeString(Hash(token))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	req.Header.Set("X-Server-ID", serverID)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Agent-Timestamp", ts)
	req.Header.Set("X-Agent-Nonce", nonce)
	req.Header.Set("X-Agent-Signature", hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("Content-Type", "application/json")
}

func healthAPICall(p *testMui, method, path string, body any) (int, string) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if p.cookie != nil {
		req.AddCookie(p.cookie)
	}
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestServerHealthEndToEndWorkflow(t *testing.T) {
	p := newTestMui(t)
	p.app.releaseVersion = "0.6.39"

	// Create 3 servers: supported (0.6.37), outdated (0.6.36), offline.
	seenNow := time.Now().UTC()
	supportedSrv := shared.Server{
		ID: ID(), Name: "srv-ok", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.37", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	oldSrv := shared.Server{
		ID: ID(), Name: "srv-old", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.36", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	offlineSrv := shared.Server{
		ID: ID(), Name: "srv-offline", Status: "offline", ManagementMode: "offline",
	}
	agentToken := "health-test-agent-token"
	for _, srv := range []shared.Server{supportedSrv, oldSrv, offlineSrv} {
		if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision) VALUES($1,$2,$3)`, srv.ID, Marshal(srv), srv.Revision); err != nil {
			t.Fatalf("insert server %s: %v", srv.Name, err)
		}
	}
	if _, err := p.store.DB.Exec(`UPDATE mui_servers SET agent_hash=$1,agent_signs=1 WHERE id=$2`, Hash(agentToken), supportedSrv.ID); err != nil {
		t.Fatalf("set agent token: %v", err)
	}

	// 1. Scan rejected for old Agent (< 0.6.37) and offline server.
	if code, body := healthAPICall(p, "POST", "/api/servers/"+oldSrv.ID+"/health/scan", nil); code != 409 || !strings.Contains(body, "0.6.37") {
		t.Fatalf("old agent scan: want 409 mentioning 0.6.37, got %d %s", code, body)
	}
	if code, body := healthAPICall(p, "POST", "/api/servers/"+offlineSrv.ID+"/health/scan", nil); code != 409 || !strings.Contains(body, "离线") {
		t.Fatalf("offline scan: want 409 mentioning offline, got %d %s", code, body)
	}

	// 2. Queue scan for supported server and verify deduplication returns same op.
	code, body := healthAPICall(p, "POST", "/api/servers/"+supportedSrv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("scan queue: want 202, got %d %s", code, body)
	}
	var op1 shared.Operation
	if err := json.Unmarshal([]byte(body), &op1); err != nil || op1.ID == "" || op1.Kind != "health.scan" {
		t.Fatalf("unexpected op1: %+v err=%v", op1, err)
	}
	code2, body2 := healthAPICall(p, "POST", "/api/servers/"+supportedSrv.ID+"/health/scan", nil)
	if code2 != 200 {
		t.Fatalf("duplicate scan: want 200 returning existing op, got %d %s", code2, body2)
	}
	var op2 shared.Operation
	_ = json.Unmarshal([]byte(body2), &op2)
	if op2.ID != op1.ID {
		t.Fatalf("duplicate scan returned different op %s != %s", op2.ID, op1.ID)
	}

	// 3. Agent claims health.scan job.
	job, err := p.store.ClaimJob(supportedSrv.ID, true)
	if err != nil || job == nil || job.ID != op1.ID || job.Kind != "health.scan" {
		t.Fatalf("claim job: job=%+v err=%v", job, err)
	}

	// 4. POST /agent/health rejects > 256 KB payload with 413.
	oversized := bytes.Repeat([]byte(" "), shared.MaxHealthReportBytes+16)
	reqBig := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(oversized))
	signHealthAgentRequest(reqBig, supportedSrv.ID, agentToken, oversized, "00000000000000000000000000000001")
	wBig := httptest.NewRecorder()
	p.handler.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized health report: want 413, got %d %s", wBig.Code, wBig.Body.String())
	}

	// 5. Record IDS 24h SSH failures >= threshold (10) so ssh.password_auth escalates to HIGH.
	now := time.Now().UTC()
	if err := p.store.AddIDSSSHFails(supportedSrv.ID, now.Truncate(time.Hour).UnixMilli(), []shared.IDSSSHFail{{IP: "203.0.113.9", Count: 15}}, now.UnixMilli()); err != nil {
		t.Fatalf("add ids fails: %v", err)
	}

	// 6. Upload first scan (password auth enabled -> escalated high; agent 0.6.37 vs 0.6.39 -> low).
	facts1 := shared.HealthFacts{
		OSFamily:   "debian",
		OSPretty:   "Debian GNU/Linux 12 (bookworm)",
		InitSystem: "systemd",
		SSH: &shared.HealthSSHFacts{
			Installed: true,
			Global: map[string]string{
				"permitemptypasswords":         "no",
				"passwordauthentication":       "yes",
				"kbdinteractiveauthentication": "no",
				"ciphers":                      "chacha20-poly1305@openssh.com",
				"kexalgorithms":                "curve25519-sha256",
				"macs":                         "hmac-sha2-256-etm@openssh.com",
				"maxauthtries":                 "4",
			},
			Root: map[string]string{
				"permitrootlogin":              "prohibit-password",
				"passwordauthentication":       "yes",
				"kbdinteractiveauthentication": "no",
			},
		},
		Accounts: &shared.HealthAccountFacts{
			PasswdRead:       true,
			ShadowRead:       true,
			SudoersChecked:   true,
			SudoersInstalled: true,
			Users: []shared.HealthPasswdUser{
				{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true},
				{Name: "debian", UID: 1000, Shell: "/bin/bash"},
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
	upload1 := shared.HealthScanUpload{
		JobID:        job.ID,
		FencingToken: job.FencingToken,
		ScannedAt:    now,
		AgentVersion: "0.6.37",
		Facts:        facts1,
	}
	raw1, _ := json.Marshal(upload1)
	req1 := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw1))
	signHealthAgentRequest(req1, supportedSrv.ID, agentToken, raw1, "00000000000000000000000000000002")
	w1 := httptest.NewRecorder()
	p.handler.ServeHTTP(w1, req1)
	if w1.Code != 200 {
		t.Fatalf("upload1: want 200, got %d %s", w1.Code, w1.Body.String())
	}

	// Verify job finished & report evaluated accurately.
	finishedOp, err := p.store.Operation(job.ID)
	if err != nil || finishedOp.Status != "success" {
		t.Fatalf("expected op success, got %+v err=%v", finishedOp, err)
	}

	code, detailBody := healthAPICall(p, "GET", "/api/servers/"+supportedSrv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get detail: want 200, got %d %s", code, detailBody)
	}
	var report1 shared.ServerHealthReport
	if err := json.Unmarshal([]byte(detailBody), &report1); err != nil {
		t.Fatalf("decode report1: %v", err)
	}
	if report1.Grade != shared.HealthGradeHigh || report1.Counts.High != 1 || report1.Counts.Low != 1 {
		t.Fatalf("unexpected report1 grade/counts: grade=%s counts=%+v", report1.Grade, report1.Counts)
	}

	var firstPassAuthFailedAt *time.Time
	for _, c := range report1.Checks {
		if c.ID == "ssh.password_auth" {
			if c.Status != shared.HealthStatusFail || c.Severity != shared.HealthSeverityHigh {
				t.Fatalf("expected ssh.password_auth escalated to high, got %+v", c)
			}
			firstPassAuthFailedAt = c.FirstFailedAt
		}
		if c.ID == "acct.new_login_user" && c.Status != shared.HealthStatusPass {
			t.Fatalf("first scan should establish baseline and pass acct.new_login_user, got %+v", c)
		}
	}
	if firstPassAuthFailedAt == nil {
		t.Fatalf("expected firstFailedAt populated for ssh.password_auth")
	}

	// Verify audit record was written for first evaluation.
	var evalAudits int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='health.evaluate' AND target=$1`, supportedSrv.ID).Scan(&evalAudits)
	if evalAudits != 1 {
		t.Fatalf("expected 1 health.evaluate audit after first scan, got %d", evalAudits)
	}

	// 7. Second scan: identical facts -> NO new audit record, first_failed_at preserved!
	code, body = healthAPICall(p, "POST", "/api/servers/"+supportedSrv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("second scan queue: %d %s", code, body)
	}
	job2, _ := p.store.ClaimJob(supportedSrv.ID, true)
	upload2 := shared.HealthScanUpload{
		JobID:        job2.ID,
		FencingToken: job2.FencingToken,
		ScannedAt:    now.Add(2 * time.Minute),
		AgentVersion: "0.6.37",
		Facts:        facts1,
	}
	raw2, _ := json.Marshal(upload2)
	req2 := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw2))
	signHealthAgentRequest(req2, supportedSrv.ID, agentToken, raw2, "00000000000000000000000000000003")
	w2 := httptest.NewRecorder()
	p.handler.ServeHTTP(w2, req2)
	if w2.Code != 200 {
		t.Fatalf("upload2: want 200, got %d %s", w2.Code, w2.Body.String())
	}
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='health.evaluate' AND target=$1`, supportedSrv.ID).Scan(&evalAudits)
	if evalAudits != 1 {
		t.Fatalf("identical rescan should not add audit record, got %d", evalAudits)
	}
	_, detailBody2 := healthAPICall(p, "GET", "/api/servers/"+supportedSrv.ID+"/health", nil)
	var report2 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(detailBody2), &report2)
	for _, c := range report2.Checks {
		if c.ID == "ssh.password_auth" {
			if c.FirstFailedAt == nil || !c.FirstFailedAt.Equal(*firstPassAuthFailedAt) {
				t.Fatalf("firstFailedAt changed across consecutive failures: %v vs %v", c.FirstFailedAt, firstPassAuthFailedAt)
			}
		}
	}

	// 8. Third scan: new login user "backdoor" added -> acct.new_login_user fails (medium) & writes new audit!
	facts3 := facts1
	acctCopy := *facts1.Accounts
	acctCopy.Users = append(append([]shared.HealthPasswdUser(nil), facts1.Accounts.Users...), shared.HealthPasswdUser{
		Name: "backdoor", UID: 1005, Shell: "/bin/bash",
	})
	facts3.Accounts = &acctCopy
	code, _ = healthAPICall(p, "POST", "/api/servers/"+supportedSrv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("third scan queue: %d", code)
	}
	job3, _ := p.store.ClaimJob(supportedSrv.ID, true)
	upload3 := shared.HealthScanUpload{
		JobID:        job3.ID,
		FencingToken: job3.FencingToken,
		ScannedAt:    now.Add(5 * time.Minute),
		AgentVersion: "0.6.37",
		Facts:        facts3,
	}
	raw3, _ := json.Marshal(upload3)
	req3 := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw3))
	signHealthAgentRequest(req3, supportedSrv.ID, agentToken, raw3, "00000000000000000000000000000004")
	w3 := httptest.NewRecorder()
	p.handler.ServeHTTP(w3, req3)
	if w3.Code != 200 {
		t.Fatalf("upload3: want 200, got %d %s", w3.Code, w3.Body.String())
	}
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='health.evaluate' AND target=$1`, supportedSrv.ID).Scan(&evalAudits)
	if evalAudits != 2 {
		t.Fatalf("result change should write 2nd audit record, got %d", evalAudits)
	}

	// 9. GET /api/health returns all 3 servers with expected grades.
	code, overviewBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview: want 200, got %d %s", code, overviewBody)
	}
	var overview shared.HealthOverviewResponse
	if err := json.Unmarshal([]byte(overviewBody), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if overview.Batch != nil {
		t.Fatalf("expected no active batch in overview, got %+v", overview.Batch)
	}
	byID := map[string]shared.ServerHealthSummary{}
	for _, s := range overview.Servers {
		byID[s.ServerID] = s
	}
	if byID[supportedSrv.ID].Grade != shared.HealthGradeHigh || byID[supportedSrv.ID].Counts.Medium != 1 {
		t.Fatalf("unexpected supported summary: %+v", byID[supportedSrv.ID])
	}
	if byID[oldSrv.ID].Grade != shared.HealthGradeUnsupported || byID[oldSrv.ID].Supported {
		t.Fatalf("unexpected old summary: %+v", byID[oldSrv.ID])
	}
	if byID[offlineSrv.ID].Grade != shared.HealthGradeUnsupported || byID[offlineSrv.ID].Supported {
		t.Fatalf("unexpected offline summary: %+v", byID[offlineSrv.ID])
	}

	// 10. Deleting server cleans up all mui_health_* tables (mark offline first as DELETE blocks online agents).
	if s, err := p.store.Server(supportedSrv.ID); err == nil {
		s.LastSeen = nil
		_ = p.store.PutServer(s)
	}
	code, _ = healthAPICall(p, "DELETE", "/api/servers/"+supportedSrv.ID, nil)
	if code != 200 {
		t.Fatalf("delete server: want 200, got %d", code)
	}
	for _, table := range []string{"mui_health_reports", "mui_health_results", "mui_health_baselines", "mui_health_baseline_state"} {
		var cnt int
		_ = p.store.DB.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE server_id=$1", supportedSrv.ID).Scan(&cnt)
		if cnt != 0 {
			t.Fatalf("table %s still has %d rows after server delete", table, cnt)
		}
	}
}

func TestAgentHealthIgnoresUnknownFields(t *testing.T) {
	p := newTestMui(t)
	seenNow := time.Now().UTC()
	srv := shared.Server{
		ID: ID(), Name: "srv-future", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.38", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	token := "future-agent-token"
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision,agent_hash,agent_signs) VALUES($1,$2,$3,$4,1)`, srv.ID, Marshal(srv), 1, Hash(token)); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("queue scan: %d %s", code, body)
	}
	job, err := p.store.ClaimJob(srv.ID, true)
	if err != nil || job == nil {
		t.Fatalf("claim job: job=%+v err=%v", job, err)
	}

	// Simulate a newer Agent sending unknown top-level and nested fields.
	payload := map[string]any{
		"jobId":        job.ID,
		"fencingToken": job.FencingToken,
		"scannedAt":    time.Now().UTC().Format(time.RFC3339),
		"agentVersion": "0.6.38",
		"futureField":  "forward-compat",
		"facts": map[string]any{
			"osFamily":      "debian",
			"futureSection": map[string]any{"enabled": true},
			"ssh": map[string]any{
				"installed": true,
				"global": map[string]string{
					"permitemptypasswords":         "no",
					"passwordauthentication":       "no",
					"kbdinteractiveauthentication": "no",
					"ciphers":                      "chacha20-poly1305@openssh.com",
					"kexalgorithms":                "curve25519-sha256",
					"macs":                         "hmac-sha2-256-etm@openssh.com",
					"maxauthtries":                 "4",
				},
				"root": map[string]string{
					"permitrootlogin":              "prohibit-password",
					"passwordauthentication":       "no",
					"kbdinteractiveauthentication": "no",
				},
			},
			"accounts": map[string]any{
				"passwdRead":       true,
				"shadowRead":       true,
				"sudoersChecked":   true,
				"sudoersInstalled": true,
				"users":            []map[string]any{{"name": "root", "uid": 0, "shell": "/bin/bash", "isRoot": true}},
			},
			"exposure": map[string]any{
				"ufwInstalled":       true,
				"ufwStatus":          "active",
				"ufwDefaultIncoming": "deny",
				"listenersChecked":   true,
			},
			"system": map[string]any{
				"timeSyncMethod":   "timedatectl",
				"timeSynchronized": true,
			},
		},
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw))
	signHealthAgentRequest(req, srv.ID, token, raw, "00000000000000000000000000000011")
	w := httptest.NewRecorder()
	p.handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("unknown fields upload: want 200, got %d %s", w.Code, w.Body.String())
	}

	code, detailBody := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get health detail: %d %s", code, detailBody)
	}
	var report shared.ServerHealthReport
	if err := json.Unmarshal([]byte(detailBody), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.ScannedAt == nil || report.Grade != shared.HealthGradeGood {
		t.Fatalf("expected saved good report, got grade=%q scannedAt=%v", report.Grade, report.ScannedAt)
	}
}

func TestHealthScanFailureReportAllowsRescanAndShowsLastFailed(t *testing.T) {
	p := newTestMui(t)
	seenNow := time.Now().UTC()
	srv := shared.Server{
		ID: ID(), Name: "srv-fail", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.37", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	token := "fail-agent-token"
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision,agent_hash,agent_signs) VALUES($1,$2,$3,$4,1)`, srv.ID, Marshal(srv), 1, Hash(token)); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("queue scan: %d %s", code, body)
	}
	job, err := p.store.ClaimJob(srv.ID, true)
	if err != nil || job == nil {
		t.Fatalf("claim job: job=%+v err=%v", job, err)
	}

	// Agent reports failure via POST /agent/report after /agent/health rejected it.
	const errMsg = "体检结果上报被拒绝：HTTP 400 invalid JSON"
	reportPayload := shared.AgentReport{
		JobID:        job.ID,
		JobKind:      "health.scan",
		JobStatus:    "failed",
		JobError:     errMsg,
		FencingToken: job.FencingToken,
	}
	raw, _ := json.Marshal(reportPayload)
	req := httptest.NewRequest("POST", "/agent/report", bytes.NewReader(raw))
	signHealthAgentRequest(req, srv.ID, token, raw, "00000000000000000000000000000012")
	w := httptest.NewRecorder()
	p.handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("POST /agent/report failed health.scan: want 200, got %d %s", w.Code, w.Body.String())
	}

	op, err := p.store.Operation(job.ID)
	if err != nil || op.Status != "failed" || op.Error != errMsg {
		t.Fatalf("expected failed op with error %q, got %+v err=%v", errMsg, op, err)
	}

	// Health detail surfaces lastFailedScan and clears activeScan.
	code, detailBody := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get detail: %d %s", code, detailBody)
	}
	var report shared.ServerHealthReport
	if err := json.Unmarshal([]byte(detailBody), &report); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if report.ActiveScan != nil {
		t.Fatalf("expected activeScan=nil after failure, got %+v", report.ActiveScan)
	}
	if report.LastFailedScan == nil || report.LastFailedScan.Status != "failed" || report.LastFailedScan.Error != errMsg {
		t.Fatalf("expected lastFailedScan with error %q, got %+v", errMsg, report.LastFailedScan)
	}

	// Operator can immediately start a fresh health scan.
	code, rescanBody := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("rescan after failure: want 202, got %d %s", code, rescanBody)
	}
	var newOp shared.Operation
	_ = json.Unmarshal([]byte(rescanBody), &newOp)
	if newOp.ID == "" || newOp.ID == job.ID {
		t.Fatalf("expected a new scan op ID, got %+v", newOp)
	}
}

func TestSSHKeyEmptyFirstScanBaselineStateVulnerabilityFixed(t *testing.T) {
	p := newTestMui(t)
	seenNow := time.Now().UTC()
	srv := shared.Server{
		ID: ID(), Name: "srv-empty-keys", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.37", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	token := "keys-agent-token"
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision,agent_hash,agent_signs) VALUES($1,$2,$3,$4,1)`, srv.ID, Marshal(srv), 1, Hash(token)); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	refreshed := time.Now().UTC().Add(-time.Hour)
	baseFacts := func(keys []shared.HealthAuthorizedKey) shared.HealthFacts {
		return shared.HealthFacts{
			OSFamily:  "ubuntu",
			OSID:      "ubuntu",
			OSVersion: "24.04",
			OSPretty:  "Ubuntu 24.04.5 LTS",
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
					Keys:    keys,
				},
			},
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
			Accounts: &shared.HealthAccountFacts{
				PasswdRead:       true,
				ShadowRead:       true,
				SudoersChecked:   true,
				SudoersInstalled: true,
				Users:            []shared.HealthPasswdUser{{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true}},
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
			},
		}
	}

	submitScan := func(nonce string, keys []shared.HealthAuthorizedKey) shared.ServerHealthReport {
		t.Helper()
		code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
		if code != 202 {
			t.Fatalf("queue scan: %d %s", code, body)
		}
		job, err := p.store.ClaimJob(srv.ID, true)
		if err != nil || job == nil {
			t.Fatalf("claim job: job=%+v err=%v", job, err)
		}
		raw, _ := json.Marshal(shared.HealthScanUpload{
			JobID:        job.ID,
			FencingToken: job.FencingToken,
			ScannedAt:    time.Now().UTC(),
			AgentVersion: "0.6.37",
			Facts:        baseFacts(keys),
		})
		req := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw))
		signHealthAgentRequest(req, srv.ID, token, raw, nonce)
		w := httptest.NewRecorder()
		p.handler.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("POST /agent/health: want 200, got %d %s", w.Code, w.Body.String())
		}
		code, detailBody := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
		if code != 200 {
			t.Fatalf("GET health: %d %s", code, detailBody)
		}
		var rep shared.ServerHealthReport
		if err := json.Unmarshal([]byte(detailBody), &rep); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		return rep
	}

	// Scan 1: 0 authorized keys -> baseline state MUST still be initialized.
	rep1 := submitScan("00000000000000000000000000000021", nil)
	if rep1.Grade != shared.HealthGradeGood {
		t.Fatalf("scan 1 want grade=good, got %q (%+v)", rep1.Grade, rep1.Counts)
	}
	initialized, err := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey)
	if err != nil || !initialized {
		t.Fatalf("expected ssh_key baseline state initialized even with 0 keys, got initialized=%v err=%v", initialized, err)
	}

	// Scan 2: 1 backdoor key appears -> MUST fail HIGH (not silently absorbed as first scan!).
	rep2 := submitScan("00000000000000000000000000000022", []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:PlantedBackdoorKey", Comment: "attacker"},
	})
	if rep2.Grade != shared.HealthGradeHigh {
		t.Fatalf("scan 2 with newly planted SSH key must be grade=high, got %q (%+v)", rep2.Grade, rep2.Counts)
	}
	var sshKeysCheck *shared.HealthCheckResult
	for i := range rep2.Checks {
		if rep2.Checks[i].ID == "ssh.keys" {
			sshKeysCheck = &rep2.Checks[i]
			break
		}
	}
	if sshKeysCheck == nil || sshKeysCheck.Status != shared.HealthStatusFail || sshKeysCheck.Severity != shared.HealthSeverityHigh {
		t.Fatalf("expected ssh.keys fail high, got %+v", sshKeysCheck)
	}
	if !strings.Contains(sshKeysCheck.Summary, "root") || !strings.Contains(sshKeysCheck.Summary, "SHA256:PlantedBackdoorKey") {
		t.Fatalf("expected user and fingerprint in summary, got %q", sshKeysCheck.Summary)
	}
}

func TestBaselineStateMigrationBackfillsExistingLoginUsers(t *testing.T) {
	p := newTestMui(t)
	srvID := ID()
	acceptedAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	if _, err := p.store.DB.Exec(
		`INSERT INTO mui_health_baselines(server_id,kind,value,accepted_at) VALUES($1,$2,$3,$4)`,
		srvID, shared.HealthBaselineLoginUser, "root", acceptedAt,
	); err != nil {
		t.Fatalf("seed legacy baseline: %v", err)
	}
	// Run the exact backfill statement from store_migrate.go.
	if _, err := p.store.DB.Exec(
		`INSERT INTO mui_health_baseline_state(server_id, kind, initialized_at) SELECT server_id, kind, MIN(accepted_at) FROM mui_health_baselines GROUP BY server_id, kind ON CONFLICT(server_id, kind) DO NOTHING`,
	); err != nil {
		t.Fatalf("backfill baseline state: %v", err)
	}
	loginInit, err := p.store.LoadHealthBaselineState(srvID, shared.HealthBaselineLoginUser)
	if err != nil || !loginInit {
		t.Fatalf("expected login_user backfilled to initialized=true, got %v err=%v", loginInit, err)
	}
	sshInit, err := p.store.LoadHealthBaselineState(srvID, shared.HealthBaselineSSHKey)
	if err != nil || sshInit {
		t.Fatalf("expected ssh_key to remain initialized=false, got %v err=%v", sshInit, err)
	}
}

func TestSSHKeyIncompleteFirstScanDelaysBaselineUntilComplete(t *testing.T) {
	p := newTestMui(t)
	seenNow := time.Now().UTC()
	srv := shared.Server{
		ID: ID(), Name: "srv-oversized-keys", Status: "online", ManagementMode: "online",
		AgentVersion: "0.6.37", FirewallMode: "ufw", LastSeen: &seenNow,
	}
	token := "oversized-agent-token"
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision,agent_hash,agent_signs) VALUES($1,$2,$3,$4,1)`, srv.ID, Marshal(srv), 1, Hash(token)); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	refreshed := time.Now().UTC().Add(-time.Hour)
	submitKeys := func(nonce string, kf *shared.HealthSSHKeysFacts) shared.ServerHealthReport {
		t.Helper()
		code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
		if code != 202 {
			t.Fatalf("queue scan: %d %s", code, body)
		}
		job, err := p.store.ClaimJob(srv.ID, true)
		if err != nil || job == nil {
			t.Fatalf("claim job: job=%+v err=%v", job, err)
		}
		facts := shared.HealthFacts{
			OSFamily:  "ubuntu",
			OSID:      "ubuntu",
			OSVersion: "24.04",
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
				Keys: kf,
			},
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
			Accounts: &shared.HealthAccountFacts{
				PasswdRead:       true,
				ShadowRead:       true,
				SudoersChecked:   true,
				SudoersInstalled: true,
				Users:            []shared.HealthPasswdUser{{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true}},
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
			},
		}
		raw, _ := json.Marshal(shared.HealthScanUpload{
			JobID:        job.ID,
			FencingToken: job.FencingToken,
			ScannedAt:    time.Now().UTC(),
			AgentVersion: "0.6.37",
			Facts:        facts,
		})
		req := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(raw))
		signHealthAgentRequest(req, srv.ID, token, raw, nonce)
		w := httptest.NewRecorder()
		p.handler.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("POST /agent/health: want 200, got %d %s", w.Code, w.Body.String())
		}
		code, detailBody := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
		if code != 200 {
			t.Fatalf("GET health: %d %s", code, detailBody)
		}
		var rep shared.ServerHealthReport
		if err := json.Unmarshal([]byte(detailBody), &rep); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		return rep
	}

	k1 := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:LegitKey1", Comment: "admin"}
	k2 := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:BackdoorKey2", Comment: "evil"}

	// Scan 1: oversized authorized_keys -> must fail MEDIUM and NOT initialize ssh_key baseline.
	rep1 := submitKeys("00000000000000000000000000000031", &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys:    []shared.HealthAuthorizedKey{k1},
		IncompleteFiles: []shared.HealthSSHKeyFileIssue{
			{User: "root", Path: "/root/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueOversized, Size: 71680},
		},
	})
	if rep1.Grade != shared.HealthGradeMedium {
		t.Fatalf("scan 1 oversized want grade=medium, got %q", rep1.Grade)
	}
	initAfter1, err := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey)
	if err != nil || initAfter1 {
		t.Fatalf("scan 1 incomplete audit MUST NOT initialize ssh_key baseline, got initialized=%v err=%v", initAfter1, err)
	}

	// Scan 2: file cleaned up, complete audit succeeds -> establishes ssh_key baseline now.
	rep2 := submitKeys("00000000000000000000000000000032", &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys:    []shared.HealthAuthorizedKey{k1},
	})
	if rep2.Grade != shared.HealthGradeGood {
		t.Fatalf("scan 2 complete audit want grade=good, got %q", rep2.Grade)
	}
	initAfter2, err := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey)
	if err != nil || !initAfter2 {
		t.Fatalf("scan 2 complete audit should initialize ssh_key baseline, got initialized=%v err=%v", initAfter2, err)
	}

	// Scan 3: a second key appears -> flagged HIGH against baseline established in scan 2.
	rep3 := submitKeys("00000000000000000000000000000033", &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys:    []shared.HealthAuthorizedKey{k1, k2},
	})
	if rep3.Grade != shared.HealthGradeHigh {
		t.Fatalf("scan 3 new key want grade=high, got %q", rep3.Grade)
	}
}



