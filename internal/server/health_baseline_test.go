package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestHealthBaselineConfirmationAndPruning(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }
	token := "baseline-test-token"

	// Scan 1: clean complete audit -> initializes both ssh_key and login_user baselines.
	facts1 := cleanPhaseCFacts(now)
	facts1.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111", Comment: "laptop"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222", Comment: "ci"},
	}
	facts1.SSH.Keys.TotalKeys = 2
	srv := seedHealthServerAndUpload(t, p, "srv-base", token, facts1, now, "20000000000000000000000000000001")

	// Scan 2: add new SSH key KeyC333, new login users deploy & ops, AND keep ssh.password_auth failing
	// so we can verify first_failed_at is preserved on baseline confirmation.
	now2 := now.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	facts2 := cleanPhaseCFacts(now2)
	facts2.SSH.Global["passwordauthentication"] = "yes"
	facts2.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111", Comment: "laptop"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222", Comment: "ci"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyC333", Comment: "new-ops"},
	}
	facts2.SSH.Keys.TotalKeys = 3
	facts2.Accounts.Users = append(facts2.Accounts.Users,
		shared.HealthPasswdUser{Name: "deploy", UID: 1001, Shell: "/bin/bash"},
		shared.HealthPasswdUser{Name: "ops", UID: 1002, Shell: "/bin/sh"},
	)
	uploadHealthFactsForServer(t, p, srv.ID, token, facts2, now2, "20000000000000000000000000000002")

	// Confirm report fails ssh.keys (high) and acct.new_login_user (medium, with structured NewLoginUsers).
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report2: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeHigh {
		t.Fatalf("want grade high, got %s", rep.Grade)
	}
	var passAuthFirstFailed *time.Time
	var foundNewUsers int
	for _, c := range rep.Checks {
		if c.ID == "ssh.password_auth" {
			passAuthFirstFailed = c.FirstFailedAt
		}
		if c.ID == "acct.new_login_user" {
			foundNewUsers = len(c.NewLoginUsers)
		}
	}
	if passAuthFirstFailed == nil || foundNewUsers != 2 {
		t.Fatalf("expected passAuthFirstFailed and 2 NewLoginUsers, got %v / %d", passAuthFirstFailed, foundNewUsers)
	}

	// Reject arbitrary values not present in the latest report or already in baseline.
	for _, bad := range []map[string]any{
		{"kind": "ssh_key", "values": []string{"root:SHA256:NonExistentKey"}, "reportVersion": rep.ReportVersion},
		{"kind": "ssh_key", "values": []string{"root:SHA256:KeyA111"}, "reportVersion": rep.ReportVersion}, // already in baseline
		{"kind": "login_user", "values": []string{"ghost"}, "reportVersion": rep.ReportVersion},
		{"kind": "login_user", "values": []string{"ubuntu"}, "reportVersion": rep.ReportVersion}, // already in baseline
	} {
		if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", bad); code != 400 {
			t.Fatalf("invalid baseline value %+v: want 400, got %d %s", bad, code, resp)
		}
	}

	// Confirm SSH key KeyC333 -> ssh.keys IMMEDIATELY passes without rescanning!
	now3 := now2.Add(3 * time.Minute)
	p.app.healthNow = func() time.Time { return now3 }
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "ssh_key",
		"values":        []string{"root:SHA256:KeyC333"},
		"reportVersion": rep.ReportVersion,
	})
	if code != 200 {
		t.Fatalf("add ssh_key baseline: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &rep)
	for _, c := range rep.Checks {
		if c.ID == "ssh.keys" && c.Status != shared.HealthStatusPass {
			t.Fatalf("expected ssh.keys pass immediately after baseline confirm, got %+v", c)
		}
		if c.ID == "ssh.password_auth" {
			if c.FirstFailedAt == nil || !c.FirstFailedAt.Equal(*passAuthFirstFailed) {
				t.Fatalf("expected ssh.password_auth firstFailedAt preserved, got %v vs %v", c.FirstFailedAt, passAuthFirstFailed)
			}
		}
	}

	// Confirm ALL new login users (all=true with explicit values + reportVersion) -> acct.new_login_user immediately passes!
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "login_user",
		"all":           true,
		"values":        []string{"deploy", "ops"},
		"reportVersion": rep.ReportVersion,
	})
	if code != 200 {
		t.Fatalf("add all login_user baseline: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &rep)
	for _, c := range rep.Checks {
		if c.ID == "acct.new_login_user" && c.Status != shared.HealthStatusPass {
			t.Fatalf("expected acct.new_login_user pass after all=true, got %+v", c)
		}
	}

	// Verify baseline add audit records exist.
	var addAudits int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_audit WHERE action='health.baseline.add' AND target=$1`, srv.ID).Scan(&addAudits)
	if addAudits != 2 {
		t.Fatalf("expected 2 health.baseline.add audits, got %d", addAudits)
	}

	// Scan 3 (INCOMPLETE SSH audit, missing KeyB222 + adds KeyD444):
	// - KeyB222 MUST NOT be pruned!
	// - Adding KeyD444 to baseline is allowed, yet ssh.keys MUST stay FAIL (medium) because audit is incomplete!
	now4 := now3.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now4 }
	facts3 := cleanPhaseCFacts(now4)
	facts3.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyC333"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyD444"},
		},
		TotalKeys: 3,
		IncompleteFiles: []shared.HealthSSHKeyFileIssue{
			{User: "root", Path: "/root/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueOversized, Size: 70000},
		},
	}
	uploadHealthFactsForServer(t, p, srv.ID, token, facts3, now4, "20000000000000000000000000000003")

	// KeyB222 must still be in mui_health_baselines because SSH audit was incomplete!
	sshBase, _ := p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineSSHKey)
	if !sshBase["root:SHA256:KeyB222"] {
		t.Fatalf("incomplete SSH audit must NOT prune KeyB222; baseline=%+v", sshBase)
	}

	// Accept KeyD444 while audit is incomplete -> allowed, yet ssh.keys still fails at medium.
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "ssh_key",
		"values":        []string{"root:SHA256:KeyD444"},
		"reportVersion": latestHealthReportVersion(t, p, srv.ID),
	})
	if code != 200 {
		t.Fatalf("accept key during incomplete audit: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &rep)
	for _, c := range rep.Checks {
		if c.ID == "ssh.keys" {
			if c.Status != shared.HealthStatusFail || c.Severity != shared.HealthSeverityMedium {
				t.Fatalf("ssh.keys must remain medium fail during incomplete audit after accepting key, got %+v", c)
			}
		}
	}

	// Scan 4 (COMPLETE audit without KeyB222 and without ops):
	// KeyB222 & ops MUST be pruned, with audit log written!
	now5 := now4.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now5 }
	facts4 := cleanPhaseCFacts(now5)
	facts4.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyC333"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyD444"},
		},
		TotalKeys: 3,
	}
	uploadHealthFactsForServer(t, p, srv.ID, token, facts4, now5, "20000000000000000000000000000004")

	sshBase, _ = p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineSSHKey)
	if sshBase["root:SHA256:KeyB222"] {
		t.Fatalf("complete SSH audit should have pruned removed KeyB222; baseline=%+v", sshBase)
	}
	var pruneDetail string
	if err := p.store.DB.QueryRow(`SELECT detail FROM mui_audit WHERE action='health.baseline.prune' AND target=$1 AND detail LIKE '%KeyB222%'`, srv.ID).Scan(&pruneDetail); err != nil {
		t.Fatalf("expected prune audit log mentioning KeyB222: %v", err)
	}

	// Scan 5: removed KeyB222 reappears -> MUST trigger high alert again!
	now6 := now5.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now6 }
	facts5 := cleanPhaseCFacts(now6)
	facts5.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222"},
		},
		TotalKeys: 2,
	}
	uploadHealthFactsForServer(t, p, srv.ID, token, facts5, now6, "20000000000000000000000000000005")
	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.Grade != shared.HealthGradeHigh {
		t.Fatalf("reappeared pruned key must trigger high alert again, got grade=%s", rep.Grade)
	}
}

func TestHealthBaselineRejectsWhenNotInitialized(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	// First scan has incomplete SSH audit -> ssh_key baseline is NOT initialized!
	facts := cleanPhaseCFacts(now)
	facts.SSH.Keys.IncompleteFiles = []shared.HealthSSHKeyFileIssue{
		{User: "root", Path: "/root/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueOversized, Size: 70000},
	}
	srv := seedHealthServerAndUpload(t, p, "srv-no-base", "no-base-tok", facts, now, "20000000000000000000000000000010")

	code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind": "ssh_key",
		"all":  true,
	})
	if code != 400 || !strings.Contains(body, "基线尚未建立") {
		t.Fatalf("uninitialized baseline: want 400 mentioning 基线尚未建立, got %d %s", code, body)
	}
}
