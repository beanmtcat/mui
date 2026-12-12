package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

// Item 2: Batch baseline confirmation must submit explicit values and reportVersion
// so newly arrived unseen items from an interleaved scan are never silently accepted.
func TestHealthBaselineInterleavedReportsRejectUnseenItems(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }
	token := "interleaved-base-token"

	// Scan 1 initializes baselines with root + KeyA111.
	facts1 := cleanPhaseCFacts(now)
	facts1.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
	}
	facts1.SSH.Keys.TotalKeys = 1
	srv := seedHealthServerAndUpload(t, p, "srv-interleaved", token, facts1, now, "30000000000000000000000000000001")

	// Scan 2 introduces KeyB222 and user deploy. Admin opens confirmation dialog at this reportVersion.
	now2 := now.Add(2 * time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	facts2 := cleanPhaseCFacts(now2)
	facts2.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222"},
	}
	facts2.SSH.Keys.TotalKeys = 2
	facts2.Accounts.Users = append(facts2.Accounts.Users, shared.HealthPasswdUser{Name: "deploy", UID: 1001, Shell: "/bin/bash"})
	uploadHealthFactsForServer(t, p, srv.ID, token, facts2, now2, "30000000000000000000000000000002")

	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report2: %d %s", code, body)
	}
	var rep2 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep2)
	if rep2.ReportVersion == "" {
		t.Fatal("expected non-empty ReportVersion in health report")
	}

	// While the modal is open, Scan 3 arrives with an attacker key KeyEvil999 and attacker user backdoor!
	now3 := now2.Add(2 * time.Minute)
	p.app.healthNow = func() time.Time { return now3 }
	facts3 := cleanPhaseCFacts(now3)
	facts3.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222"},
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyEvil999"},
	}
	facts3.SSH.Keys.TotalKeys = 3
	facts3.Accounts.Users = append(facts3.Accounts.Users,
		shared.HealthPasswdUser{Name: "deploy", UID: 1001, Shell: "/bin/bash"},
		shared.HealthPasswdUser{Name: "backdoor", UID: 1002, Shell: "/bin/sh"},
	)
	uploadHealthFactsForServer(t, p, srv.ID, token, facts3, now3, "30000000000000000000000000000003")

	// 1. Blind all=true without values must be rejected (400).
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind": "ssh_key",
		"all":  true,
	}); code != 400 {
		t.Fatalf("blind all=true without values should return 400, got %d %s", code, resp)
	}

	// 2. Submitting modal's stale reportVersion from Scan 2 must return 409 Conflict and add NOTHING.
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "ssh_key",
		"all":           true,
		"values":        []string{"root:SHA256:KeyB222"},
		"reportVersion": rep2.ReportVersion,
	}); code != 409 {
		t.Fatalf("stale reportVersion should return 409, got %d %s", code, resp)
	}
	sshBase, _ := p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineSSHKey)
	if sshBase["root:SHA256:KeyB222"] || sshBase["root:SHA256:KeyEvil999"] {
		t.Fatalf("409 mismatch must not modify baselines: %+v", sshBase)
	}

	// 3. Omitting reportVersion is rejected with 400 (snapshot binding is mandatory).
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":   "ssh_key",
		"all":    true,
		"values": []string{"root:SHA256:KeyB222"},
	}); code != 400 {
		t.Fatalf("missing reportVersion should return 400, got %d %s", code, resp)
	}

	// 4. With current reportVersion, explicit values ONLY accept what was listed (KeyB222); KeyEvil999 stays pending!
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "ssh_key",
		"all":           true,
		"values":        []string{"root:SHA256:KeyB222"},
		"reportVersion": latestHealthReportVersion(t, p, srv.ID),
	}); code != 200 {
		t.Fatalf("explicit value add failed: %d %s", code, resp)
	}
	sshBase, _ = p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineSSHKey)
	if !sshBase["root:SHA256:KeyB222"] || sshBase["root:SHA256:KeyEvil999"] {
		t.Fatalf("KeyEvil999 must remain outside baseline: %+v", sshBase)
	}
	// Verify KeyEvil999 is still flagged in report.
	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report after partial add: %d %s", code, body)
	}
	var rep3 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep3)
	foundEvil := false
	for _, c := range rep3.Checks {
		if c.ID == "ssh.keys" {
			if c.Status != shared.HealthStatusFail {
				t.Fatalf("ssh.keys should still fail with KeyEvil999, got %+v", c)
			}
			for _, k := range c.SSHKeys {
				if k.Fingerprint == "SHA256:KeyEvil999" {
					foundEvil = true
				}
			}
		}
	}
	if !foundEvil {
		t.Fatal("expected unseen KeyEvil999 to remain in pending ssh.keys findings")
	}

	// Same stale reportVersion rejection for login_user: backdoor must remain pending.
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":          "login_user",
		"all":           true,
		"values":        []string{"deploy"},
		"reportVersion": rep2.ReportVersion,
	}); code != 409 {
		t.Fatalf("stale reportVersion for login_user should return 409, got %d %s", code, resp)
	}
	userBase, _ := p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineLoginUser)
	if userBase["deploy"] || userBase["backdoor"] {
		t.Fatalf("stale login_user confirm must not modify baselines: %+v", userBase)
	}
}

// Item 3: Incomplete collection (truncated passwd, sshd -T fallback, failed index refresh
// with stale cache, truncated listeners/UFW/sudoers) must never yield overall grade "good"
// or falsely claim/write baselines, while already-discovered issues still alert.
func TestIncompleteCollectionNeverPassesAsGoodOrInitializesBaseline(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }
	token := "incomplete-audit-token"

	twoDaysAgo := now.Add(-48 * time.Hour)
	facts := cleanPhaseCFacts(now)
	facts.Accounts.PasswdTruncated = true
	facts.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked:          true,
		UsedDefaultPaths: true,
		Keys:             []shared.HealthAuthorizedKey{{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:Key1"}},
		TotalKeys:        1,
	}
	facts.Errors = map[string]string{"ssh": "sshd -T failed: exit status 255"}
	facts.Patches.IndexRefreshedAt = &twoDaysAgo
	facts.Patches.IndexRefreshAttempted = true
	facts.Patches.IndexRefreshError = "apt-get update: Temporary failure resolving mirror"

	srv := seedHealthServerAndUpload(t, p, "srv-incomplete-codex", token, facts, now, "30000000000000000000000000000010")

	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)

	if rep.Grade == shared.HealthGradeGood {
		t.Fatalf("incomplete collection must NEVER yield grade=good, got %+v", rep)
	}
	if rep.Grade != shared.HealthGradeIncomplete {
		t.Fatalf("expected grade=incomplete, got %q (reason=%q)", rep.Grade, rep.IncompleteReason)
	}

	byID := map[string]shared.HealthCheckResult{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["acct.uid0"].Status != shared.HealthStatusUnknown {
		t.Fatalf("truncated passwd must make acct.uid0 unknown, got %+v", byID["acct.uid0"])
	}
	if byID["acct.new_login_user"].Status != shared.HealthStatusUnknown || strings.Contains(byID["acct.new_login_user"].Summary, "首次体检已建立") {
		t.Fatalf("truncated passwd must make acct.new_login_user unknown without claiming baseline init, got %+v", byID["acct.new_login_user"])
	}
	if byID["ssh.keys"].Status != shared.HealthStatusUnknown || strings.Contains(byID["ssh.keys"].Summary, "首次体检已建立") {
		t.Fatalf("sshd -T failure fallback must make ssh.keys unknown without claiming baseline init, got %+v", byID["ssh.keys"])
	}
	if byID["patch.index"].Status != shared.HealthStatusFail {
		t.Fatalf("failed index refresh with 2-day cache must fail patch.index, got %+v", byID["patch.index"])
	}
	if byID["patch.security"].Status != shared.HealthStatusUnknown {
		t.Fatalf("failed index refresh with 0 stale updates must make patch.security unknown, got %+v", byID["patch.security"])
	}

	// Verify neither baseline was initialized in DB!
	loginInit, _ := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineLoginUser)
	sshInit, _ := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey)
	if loginInit || sshInit {
		t.Fatalf("baselines must NOT initialize on incomplete data: loginInit=%v sshInit=%v", loginInit, sshInit)
	}

	// Verify already-discovered issues in truncated/stale data STILL fail!
	t.Run("discovered issues still fail despite truncation or stale refresh", func(t *testing.T) {
		uid0 := evalAcctUID0(shared.HealthFacts{
			Accounts: &shared.HealthAccountFacts{
				PasswdRead:      true,
				PasswdTruncated: true,
				Users: []shared.HealthPasswdUser{
					{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true},
					{Name: "toor", UID: 0, Shell: "/bin/sh", IsRoot: false},
				},
			},
		})
		if uid0.Status != shared.HealthStatusFail || uid0.Severity != shared.HealthSeverityCritical {
			t.Fatalf("discovered extra UID 0 must still fail critical, got %+v", uid0)
		}

		sec := evalPatchSecurity(shared.HealthFacts{
			OSFamily: "debian",
			Patches: &shared.HealthPatchFacts{
				PackageManager:        "apt",
				Simulated:             true,
				IndexRefreshAttempted: true,
				IndexRefreshError:     "mirror down",
				TotalUpdates:          1,
				SecurityUpdates:       1,
				Updates:               []shared.HealthPackageUpdate{{Name: "openssl", Candidate: "3.0.15", Security: true}},
			},
		})
		if sec.Status != shared.HealthStatusFail || !strings.Contains(sec.Actual, "刷新失败") {
			t.Fatalf("already discovered security updates must still fail with refresh note, got %+v", sec)
		}

		sudoTrunc := evalAcctSudoNoPasswd(shared.HealthFacts{
			Accounts: &shared.HealthAccountFacts{
				SudoersChecked:        true,
				SudoersInstalled:      true,
				SudoNoPasswdTruncated: true,
			},
		})
		if sudoTrunc.Status != shared.HealthStatusUnknown {
			t.Fatalf("truncated empty sudoers must be unknown, got %+v", sudoTrunc)
		}

		listTrunc := evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				ListenersChecked:   true,
				ListenersTruncated: true,
			},
		}, healthEvalContext{Server: shared.Server{FirewallMode: "ufw"}})
		if listTrunc.Status != shared.HealthStatusUnknown {
			t.Fatalf("truncated listeners with 0 risky hits must be unknown, got %+v", listTrunc)
		}
	})
}

// Item 4 & Item 9: net.docker_bypass, Docker published ports in net.risky_service,
// and UFW rule-order-aware remediation covering all exposed ports.
func TestDockerBypassAndRiskyServiceWithUFWRemediation(t *testing.T) {
	ufwCtx := healthEvalContext{Server: shared.Server{FirewallMode: "ufw"}}

	// 1. Docker publishes PostgreSQL on 0.0.0.0:5432 with EMPTY host listeners and UFW DENY 5432 ->
	// BOTH net.docker_bypass and net.risky_service MUST fail!
	dockerPGFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{To: "5432/tcp", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			},
			ListenersChecked: true,
			Listeners:        nil, // No host listener entry at all
		},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{
					Name: "pg-prod",
					Ports: []shared.HealthDockerPort{
						{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"},
					},
				},
			},
		},
	}
	bypass := evalNetDockerBypass(dockerPGFacts, ufwCtx)
	if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium {
		t.Fatalf("expected net.docker_bypass medium fail, got %+v", bypass)
	}
	risky := evalNetRiskyService(dockerPGFacts, ufwCtx)
	if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
		t.Fatalf("expected Docker wildcard PostgreSQL to fail net.risky_service high even with empty host listeners and UFW DENY, got %+v", risky)
	}
	if !strings.Contains(risky.Actual, "pg-prod") || !strings.Contains(risky.Actual, "绕过 UFW") {
		t.Fatalf("expected Docker container + UFW bypass detail, got %q", risky.Actual)
	}

	// 2. Port remapping: 0.0.0.0:15432 -> 5432/tcp and IPv6 :: :16379 -> 6379/tcp
	remapFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{ListenersChecked: true},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{
					Name: "pg-remap",
					Ports: []shared.HealthDockerPort{
						{HostIP: "0.0.0.0", HostPort: 15432, ContainerPort: 5432, Proto: "tcp"},
						{HostIP: "::", HostPort: 16379, ContainerPort: 6379, Proto: "tcp"},
					},
				},
			},
		},
	}
	remapRisky := evalNetRiskyService(remapFacts, ufwCtx)
	if remapRisky.Status != shared.HealthStatusFail || !strings.Contains(remapRisky.Actual, "15432->5432") || !strings.Contains(remapRisky.Actual, "16379->6379") {
		t.Fatalf("expected remapped Docker IPv4/IPv6 risky ports to fail, got %+v", remapRisky)
	}

	// 3. Loopback-only Docker port passes both net.docker_bypass and net.risky_service.
	loopFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{ListenersChecked: true},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{
					Name: "pg-local",
					Ports: []shared.HealthDockerPort{
						{HostIP: "127.0.0.1", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"},
						{HostIP: "::1", HostPort: 6379, ContainerPort: 6379, Proto: "tcp"},
					},
				},
			},
		},
	}
	if r := evalNetDockerBypass(loopFacts, ufwCtx); r.Status != shared.HealthStatusPass {
		t.Fatalf("loopback-only Docker ports should pass net.docker_bypass, got %+v", r)
	}
	if r := evalNetRiskyService(loopFacts, ufwCtx); r.Status != shared.HealthStatusPass {
		t.Fatalf("loopback-only Docker ports should pass net.risky_service, got %+v", r)
	}

	// 4. Truncated Docker containers/ports -> unknown instead of pass.
	truncDockerFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{ListenersChecked: true},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "many-ports", PortsTruncated: true},
			},
		},
	}
	if r := evalNetDockerBypass(truncDockerFacts, ufwCtx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("PortsTruncated should yield unknown for net.docker_bypass, got %+v", r)
	}
	if r := evalNetRiskyService(truncDockerFacts, ufwCtx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("PortsTruncated should yield unknown for net.risky_service, got %+v", r)
	}

	// 5. Item 9: Multiple host ports allowed by earlier UFW ALLOW rules ->
	// list ALL ports and exact source RuleNumbers (and omit #N for legacy rules without RuleNumber),
	// NEVER emit bare "ufw deny <port>/tcp", and avoid overclaiming external reachability.
	multiHostFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{RuleNumber: 1, To: "80,443/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 80, PortTo: 80, Protos: []string{"tcp"}},
				{RuleNumber: 1, To: "80,443/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 443, PortTo: 443, Protos: []string{"tcp"}},
				{RuleNumber: 2, To: "3306/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 3306, PortTo: 3306, Protos: []string{"tcp"}},
				{RuleNumber: 0, To: "6379/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 6379, PortTo: 6379, Protos: []string{"tcp"}},
			},
			ListenersChecked: true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "mysqld"},
				{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"},
			},
		},
	}
	multiRes := evalNetRiskyService(multiHostFacts, ufwCtx)
	if multiRes.Status != shared.HealthStatusFail {
		t.Fatalf("want fail, got %+v", multiRes)
	}
	// Rule 3306 is at array index 2 (3rd element) but its source RuleNumber is #2!
	if !strings.Contains(multiRes.Actual, "#2 3306/tcp ALLOW IN Anywhere") {
		t.Fatalf("Actual must report true source RuleNumber #2, got %q", multiRes.Actual)
	}
	// Rule 6379 has RuleNumber=0 (legacy payload) -> must NOT fabricate #4.
	if strings.Contains(multiRes.Actual, "#4 6379/tcp") || !strings.Contains(multiRes.Actual, "6379/tcp ALLOW IN Anywhere") {
		t.Fatalf("legacy rule without RuleNumber must omit #N, got %q", multiRes.Actual)
	}
	if strings.Contains(multiRes.Actual, "已确认公网可达") {
		t.Fatalf("host firewall inference must not claim verified external reachability: %q", multiRes.Actual)
	}
	if strings.Contains(multiRes.Remediation.Debian, "sudo ufw deny 3306/tcp") {
		t.Fatalf("Remediation must not suggest appending bare ufw deny after ALLOW rule: %q", multiRes.Remediation.Debian)
	}
	if !strings.Contains(multiRes.Remediation.Debian, "ufw status numbered") {
		t.Fatalf("Remediation should guide checking ufw status numbered and rule order: %q", multiRes.Remediation.Debian)
	}
	if !isKnownHealthCheckID("net.docker_bypass") {
		t.Fatal("net.docker_bypass must be registered in healthCheckOrder / isKnownHealthCheckID")
	}
}

// Follow-up Item 1: Dual-stack listeners preserve address families so single-sided
// IPv6-only or IPv4-only UFW allows are detected accurately.
func TestDualStackSingleSidedUFWExposure(t *testing.T) {
	ufwCtx := healthEvalContext{Server: shared.Server{FirewallMode: "ufw"}}
	dualListeners := []shared.IDSListenPort{
		{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres"},
	}

	// IPv6-only allow while IPv4 is denied -> MUST fail!
	v6Only := evalNetRiskyService(shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{RuleNumber: 1, To: "5432/tcp (v6)", Action: "ALLOW", Direction: "IN", From: "Anywhere (v6)", V6: true, PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			},
			ListenersChecked: true,
			Listeners:        dualListeners,
		},
	}, ufwCtx)
	if v6Only.Status != shared.HealthStatusFail || v6Only.Severity != shared.HealthSeverityHigh {
		t.Fatalf("IPv6-only UFW allow on dual-stack listener must fail high, got %+v", v6Only)
	}

	// IPv4-only allow while IPv6 is denied -> MUST fail!
	v4Only := evalNetRiskyService(shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{RuleNumber: 1, To: "5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", V6: false, PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			},
			ListenersChecked: true,
			Listeners:        dualListeners,
		},
	}, ufwCtx)
	if v4Only.Status != shared.HealthStatusFail || v4Only.Severity != shared.HealthSeverityHigh {
		t.Fatalf("IPv4-only UFW allow on dual-stack listener must fail high, got %+v", v4Only)
	}
}

// Follow-up Item 2: When global sshd -T succeeds but root Match query (ssh_root) fails,
// ssh.keys must return unknown, must NOT initialize baseline, and must NOT prune existing baseline.
func TestSSHRootFailurePausesSSHKeyBaselineInitAndPruning(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }
	token := "ssh-root-fail-token"

	// Case A: First scan with global sshd OK + ssh_root error (UsedDefaultPaths=false!).
	facts1 := cleanPhaseCFacts(now)
	facts1.SSH.Root = nil
	facts1.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked:          true,
		UsedDefaultPaths: false,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
		},
		TotalKeys: 1,
	}
	facts1.Errors = map[string]string{"ssh_root": "sshd -T -C user=root failed"}
	srv := seedHealthServerAndUpload(t, p, "srv-ssh-root-fail", token, facts1, now, "50000000000000000000000000000001")

	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report1: %d %s", code, body)
	}
	var rep1 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep1)
	if rep1.Grade != shared.HealthGradeIncomplete {
		t.Fatalf("expected grade=incomplete on ssh_root failure, got %q", rep1.Grade)
	}
	for _, c := range rep1.Checks {
		if c.ID == "ssh.keys" && c.Status != shared.HealthStatusUnknown {
			t.Fatalf("expected ssh.keys unknown when ssh_root failed, got %+v", c)
		}
	}
	if init, _ := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey); init {
		t.Fatal("ssh_key baseline MUST NOT initialize when ssh_root failed")
	}

	// Case B: Complete scan initializes baseline with KeyA111 + KeyB222;
	// subsequent scan with ssh_root failure missing KeyB222 MUST NOT prune KeyB222!
	now2 := now.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	facts2 := cleanPhaseCFacts(now2)
	facts2.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked: true,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyB222"},
		},
		TotalKeys: 2,
	}
	uploadHealthFactsForServer(t, p, srv.ID, token, facts2, now2, "50000000000000000000000000000002")
	if init, _ := p.store.LoadHealthBaselineState(srv.ID, shared.HealthBaselineSSHKey); !init {
		t.Fatal("expected ssh_key baseline initialized after complete scan")
	}

	now3 := now2.Add(5 * time.Minute)
	p.app.healthNow = func() time.Time { return now3 }
	facts3 := cleanPhaseCFacts(now3)
	facts3.SSH.Root = nil
	facts3.SSH.Keys = &shared.HealthSSHKeysFacts{
		Checked:           true,
		RootPathsFallback: true,
		Keys: []shared.HealthAuthorizedKey{
			{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:KeyA111"},
		},
		TotalKeys: 1,
	}
	facts3.Errors = map[string]string{"ssh_root": "sshd -T -C user=root failed"}
	uploadHealthFactsForServer(t, p, srv.ID, token, facts3, now3, "50000000000000000000000000000003")

	base, _ := p.store.LoadHealthBaselines(srv.ID, shared.HealthBaselineSSHKey)
	if !base["root:SHA256:KeyB222"] {
		t.Fatalf("ssh_root failure MUST NOT prune existing baseline KeyB222: %+v", base)
	}
}

// Follow-up Items 3 & 4: Re-enrollment cancels active health scans (unblocking immediate rescans),
// blocks stale/cross-generation /agent/health uploads (401 old token, 409 stale generation),
// and pauses historical ignores by default until explicitly re-approved.
func TestReenrollCancelsActiveHealthScanAndPausesHistoricalIgnores(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	id, auth := p.enroll("reenroll-scan-ignore-srv")
	p.newAgent(auth)
	srv, _ := p.store.Server(id)
	srv.AgentVersion = "0.6.37"
	srv.LastSeen = &now
	_ = p.store.PutServer(srv)
	oldToken := strings.TrimPrefix(auth["Authorization"], "Bearer ")

	// 1. Initial scan with ssh.password_auth failing -> admin ignores it -> grade becomes good.
	facts1 := cleanPhaseCFacts(now)
	facts1.SSH.Global["passwordauthentication"] = "yes"
	facts1.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:OldKey1"},
	}
	facts1.SSH.Keys.TotalKeys = 1
	uploadHealthFactsForServer(t, p, id, oldToken, facts1, now, "60000000000000000000000000000001")
	if code, body := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "pre-reinstall exception",
		"days":          90,
		"reportVersion": latestHealthReportVersion(t, p, id),
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("add ignore: %d %s", code, body)
	}

	// 2. Queue a health scan via batch API and claim it so it's actively running in both mui_operations & mui_health_scan_queue.
	code, batchBody := healthAPICall(p, "POST", "/api/health/scan", map[string]any{"serverIds": []string{id}})
	if code != 202 {
		t.Fatalf("start batch scan: %d %s", code, batchBody)
	}
	p.app.ProcessHealthScanQueue()
	oldJob, err := p.store.ClaimJob(id, true)
	if err != nil || oldJob == nil || oldJob.Kind != "health.scan" {
		t.Fatalf("claim old health.scan: job=%+v err=%v", oldJob, err)
	}

	// 3. Server re-enrolls while old health.scan is still running!
	newAuth := reenrollTestServer(t, p, id)
	srvAfter, _ := p.store.Server(id)
	srvAfter.AgentVersion = "0.6.37"
	now2 := now.Add(2 * time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	srvAfter.LastSeen = &now2
	_ = p.store.PutServer(srvAfter)
	newToken := strings.TrimPrefix(newAuth["Authorization"], "Bearer ")

	// Old health.scan op must now be failed (not active) and queue row failed!
	if active, err := p.store.ActiveHealthScanOp(id); err != nil || active != nil {
		t.Fatalf("expected no active health.scan after reenroll, got op=%+v err=%v", active, err)
	}
	oldOpRow, err := p.store.Operation(oldJob.ID)
	if err != nil || oldOpRow.Status != "failed" {
		t.Fatalf("expected old health.scan marked failed after reenroll, got %+v err=%v", oldOpRow, err)
	}
	if qMap, err := p.store.ActiveQueuedHealthServers(); err != nil || len(qMap) != 0 {
		t.Fatalf("expected active batch queue cleared on reenroll, got %+v err=%v", qMap, err)
	}

	// 4. Late upload from old token must be rejected (401), AND cross-generation upload with new token must be rejected (409).
	staleUpload := shared.HealthScanUpload{
		JobID:        oldJob.ID,
		FencingToken: oldJob.FencingToken,
		ScannedAt:    now2,
		AgentVersion: "0.6.37",
		Facts:        cleanPhaseCFacts(now2),
	}
	rawStale, _ := json.Marshal(staleUpload)
	reqOldTok := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(rawStale))
	signHealthAgentRequest(reqOldTok, id, oldToken, rawStale, "60000000000000000000000000000002")
	recOldTok := httptest.NewRecorder()
	p.handler.ServeHTTP(recOldTok, reqOldTok)
	if recOldTok.Code != 401 {
		t.Fatalf("old agent token upload must return 401, got %d %s", recOldTok.Code, recOldTok.Body.String())
	}

	// Even if a stale-generation op were somehow still running in DB, generation check rejects it (409).
	fakeRunningOldOp := shared.Operation{
		ID:               ID(),
		ServerID:         id,
		Kind:             "health.scan",
		Status:           "running",
		EnrollGeneration: srv.EnrollGeneration,
		FencingToken:     "tok-stale-gen",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := p.store.PutOperation(fakeRunningOldOp, shared.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	staleGenUpload := shared.HealthScanUpload{
		JobID:        fakeRunningOldOp.ID,
		FencingToken: fakeRunningOldOp.FencingToken,
		ScannedAt:    now2,
		AgentVersion: "0.6.37",
		Facts:        cleanPhaseCFacts(now2),
	}
	rawStaleGen, _ := json.Marshal(staleGenUpload)
	reqNewTokOldGen := httptest.NewRequest("POST", "/agent/health", bytes.NewReader(rawStaleGen))
	signHealthAgentRequest(reqNewTokOldGen, id, newToken, rawStaleGen, "60000000000000000000000000000003")
	recNewTokOldGen := httptest.NewRecorder()
	p.handler.ServeHTTP(recNewTokOldGen, reqNewTokOldGen)
	if recNewTokOldGen.Code != 409 {
		t.Fatalf("cross-generation upload must return 409, got %d %s", recNewTokOldGen.Code, recNewTokOldGen.Body.String())
	}
	// Mark fake op finished so we can immediately start a clean fresh scan.
	_ = p.store.FinishJob(fakeRunningOldOp.ID, "failed", "cleanup")

	// 5. Admin can IMMEDIATELY trigger a fresh scan on the re-enrolled server!
	// Without manually removing the pre-reenroll ignore, ssh.password_auth MUST NOT silently pass!
	factsFresh := cleanPhaseCFacts(now2)
	factsFresh.SSH.Global["passwordauthentication"] = "yes"
	factsFresh.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:OldKey1"},
	}
	factsFresh.SSH.Keys.TotalKeys = 1
	uploadHealthFactsForServer(t, p, id, newToken, factsFresh, now2, "60000000000000000000000000000004")

	code, body := healthAPICall(p, "GET", "/api/servers/"+id+"/health", nil)
	if code != 200 {
		t.Fatalf("get fresh report: %d %s", code, body)
	}
	var freshRep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &freshRep)
	if freshRep.StaleAfterReenroll {
		t.Fatal("fresh scan after reenroll must not be staleAfterReenroll")
	}
	if freshRep.Grade == shared.HealthGradeGood {
		t.Fatalf("historical pre-reenroll ignore MUST be paused by default so grade is not good, got %+v", freshRep)
	}
	if freshRep.Grade != shared.HealthGradeMedium {
		t.Fatalf("expected medium grade with paused ssh.password_auth ignore, got %q", freshRep.Grade)
	}
	foundPaused := false
	pausedIgnoreVersion := ""
	for _, c := range freshRep.Checks {
		if c.ID == "ssh.password_auth" {
			if c.Ignored || !c.IgnorePausedByReenroll || c.Ignore == nil || c.Ignore.Reason != "pre-reinstall exception" || c.Ignore.Version == "" {
				t.Fatalf("expected ssh.password_auth paused-by-reenroll with history & version intact, got %+v", c)
			}
			foundPaused = true
			pausedIgnoreVersion = c.Ignore.Version
		}
	}
	if !foundPaused {
		t.Fatal("ssh.password_auth not found in fresh report")
	}

	// Re-approving the ignore under the new enrollment generation with matching ignoreVersion re-activates it -> grade returns to good.
	if code, body = healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "re-approved after reinstall",
		"days":          90,
		"reportVersion": freshRep.ReportVersion,
		"ignoreVersion": pausedIgnoreVersion,
	}); code != 200 {
		t.Fatalf("re-approve ignore: %d %s", code, body)
	}
	var reapproved shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &reapproved)
	if reapproved.Grade != shared.HealthGradeGood {
		t.Fatalf("expected grade=good after explicitly re-approving ignore, got %q", reapproved.Grade)
	}
}

// Follow-up Item 8: Online and offline queueApply transactions must keep the standalone
// mui_servers.revision column in sync with the JSON data revision.
func TestQueueApplySyncsStandaloneRevisionColumn(t *testing.T) {
	p := newTestMui(t)
	// 1. Online server
	idOnline, auth := p.enroll("rev-sync-online")
	p.newAgent(auth)
	if err := p.app.queueApply(idOnline, "nodes.apply"); err != nil {
		t.Fatalf("online queueApply: %v", err)
	}
	srvOnline, _ := p.store.Server(idOnline)
	var colRev int64
	if err := p.store.DB.QueryRow(`SELECT revision FROM mui_servers WHERE id=$1`, idOnline).Scan(&colRev); err != nil {
		t.Fatal(err)
	}
	if srvOnline.Revision == 0 || colRev != srvOnline.Revision {
		t.Fatalf("online revision column out of sync: json=%d column=%d", srvOnline.Revision, colRev)
	}

	// 2. Offline-managed server
	idOffline := createOfflineServer(p, "rev-sync-offline", "198.51.100.10")
	if err := p.app.queueApply(idOffline, "nodes.apply"); err != nil {
		t.Fatalf("offline queueApply: %v", err)
	}
	srvOffline, _ := p.store.Server(idOffline)
	var colRevOffline int64
	if err := p.store.DB.QueryRow(`SELECT revision FROM mui_servers WHERE id=$1`, idOffline).Scan(&colRevOffline); err != nil {
		t.Fatal(err)
	}
	if srvOffline.Revision == 0 || colRevOffline != srvOffline.Revision {
		t.Fatalf("offline revision column out of sync: json=%d column=%d", srvOffline.Revision, colRevOffline)
	}
}

// Item 5: Status updates during re-enroll, manual reapply, agent report, and soft-delete
// must never read/rewrite encrypted node secrets even when the stored ciphertext is corrupted.
func TestNodeStatusUpdatesPreserveUndecryptableSecretByteForByte(t *testing.T) {
	p := newTestMui(t)
	id, auth := p.enroll("secret-preserve-srv")
	p.newAgent(auth)

	code, created, _ := p.do("POST", "/api/nodes", map[string]any{
		"serverId":      id,
		"name":          "snell-node",
		"protocol":      "snell",
		"port":          24443,
		"snellPort":     24444,
		"shadowTlsHost": "example.com",
		"enabled":       true,
	}, nil)
	if code != 201 {
		t.Fatalf("create node: %d %v", code, created)
	}
	nodeID := created["id"].(string)

	// Mark node active first via normal job completion.
	code, job, _ := p.do("GET", "/agent/job", nil, auth)
	if code != 200 {
		t.Fatalf("claim initial apply: %d %v", code, job)
	}
	if code, _, _ := p.do("POST", "/agent/report", map[string]any{
		"jobId":        job["id"],
		"jobStatus":    "success",
		"fencingToken": job["fencingToken"],
		"ufwStatus":    "active",
	}, auth); code != 200 {
		t.Fatalf("finish initial apply: %d", code)
	}

	// Replace the stored secret and shadow_tls_secret columns with undecryptable raw ciphertext.
	const rawBadSecret = "corrupted-ciphertext-must-stay-intact-v1"
	const rawBadShadow = "corrupted-shadow-ciphertext-must-stay-intact-v1"
	if _, err := p.store.DB.Exec(`UPDATE mui_nodes SET secret=$1, shadow_tls_secret=$2 WHERE id=$3`, rawBadSecret, rawBadShadow, nodeID); err != nil {
		t.Fatal(err)
	}
	assertSecretsUnchanged := func(step string) {
		t.Helper()
		var gotSecret, gotShadow string
		if err := p.store.DB.QueryRow(`SELECT secret, shadow_tls_secret FROM mui_nodes WHERE id=$1`, nodeID).Scan(&gotSecret, &gotShadow); err != nil {
			t.Fatalf("%s: query secret: %v", step, err)
		}
		if gotSecret != rawBadSecret || gotShadow != rawBadShadow {
			t.Fatalf("%s: secret column was modified! secret=%q shadow=%q", step, gotSecret, gotShadow)
		}
	}

	// 1. Re-enrollment marks active node pending via UpdateNodeDataTx without touching secret.
	newAuth := reenrollTestServer(t, p, id)
	assertSecretsUnchanged("after agentEnroll")
	n, err := p.store.Node(nodeID)
	if err != nil || n.Status != "pending" {
		t.Fatalf("expected node pending after reenroll, got %+v err=%v", n, err)
	}

	// 2. Heartbeat after re-enroll triggers auto-reapply, which fails cleanly on the corrupted secret
	// without overwriting secret columns; then bring server online directly to test manual reapplyServer.
	if code, _, _ := p.do("POST", "/agent/report", map[string]any{
		"agentVersion": "0.6.37",
		"ufwStatus":    "active",
		"hostReported": true,
	}, newAuth); code != 500 {
		t.Fatalf("expected 500 when auto-reapply hits undecryptable secret, got %d", code)
	}
	assertSecretsUnchanged("after failed auto-reapply heartbeat")
	srvOnline, _ := p.store.Server(id)
	nowOnline := time.Now().UTC()
	srvOnline.Status = "online"
	srvOnline.LastSeen = &nowOnline
	srvOnline.UFWStatus = "active"
	if err := p.store.PutServer(srvOnline); err != nil {
		t.Fatal(err)
	}
	// Put node in error status directly to exercise reapplyServer's error->pending path.
	n.Status = "error"
	if err := p.store.UpdateNodeData(n); err != nil {
		t.Fatal(err)
	}
	assertSecretsUnchanged("after UpdateNodeData")

	code, _, _ = p.do("POST", "/api/servers/"+id+"/apply", nil, nil)
	if code == 202 {
		t.Fatal("expected reapply to fail when node secret cannot be decrypted")
	}
	assertSecretsUnchanged("after failed reapplyServer")
	n, _ = p.store.Node(nodeID)
	if n.Status != "error" {
		t.Fatalf("failed reapply must roll back / not mutate node status, got %q", n.Status)
	}

	// 3. Updating node metadata without password must also fail cleanly (500) without clobbering secret.
	code, _, _ = p.do("PATCH", "/api/nodes/"+nodeID, map[string]any{
		"name":          "snell-renamed",
		"protocol":      "snell",
		"port":          24443,
		"snellPort":     24444,
		"shadowTlsHost": "example.com",
		"enabled":       true,
	}, nil)
	if code != 500 {
		t.Fatalf("PATCH node with undecryptable secret should return 500, got %d", code)
	}
	assertSecretsUnchanged("after failed PATCH node")

	// 4. Soft-delete node uses UpdateNodeData (not PutNode) so secret column stays intact even if queueApply fails.
	_, _, _ = p.do("DELETE", "/api/nodes/"+nodeID, nil, nil)
	assertSecretsUnchanged("after DELETE node")
}

// Item 6: After a server re-enrolls, prior health reports must be flagged staleAfterReenroll
// with grade=unscanned, excluded from fleet software, while preserving original baselines
// and allowing admins to review/remove pre-existing ignores.
func TestReenrollMarksOldHealthReportStaleAndPreservesBaseline(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	id, auth := p.enroll("reenroll-health-srv")
	p.newAgent(auth)
	// Upgrade server AgentVersion so healthSupportCheck passes.
	srv, _ := p.store.Server(id)
	srv.AgentVersion = "0.6.37"
	_ = p.store.PutServer(srv)
	token := strings.TrimPrefix(auth["Authorization"], "Bearer ")

	// Scan 1: clean report except ssh.password_auth=yes (so we can ignore it and verify review after reenroll).
	facts1 := cleanPhaseCFacts(now)
	facts1.SSH.Global["passwordauthentication"] = "yes"
	facts1.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:OrigKey1"},
	}
	facts1.SSH.Keys.TotalKeys = 1
	uploadHealthFactsForServer(t, p, id, token, facts1, now, "40000000000000000000000000000001")

	// Ignore ssh.password_auth so overall grade becomes "good".
	if code, body := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "legacy jumpbox",
		"days":          90,
		"reportVersion": latestHealthReportVersion(t, p, id),
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("add ignore: %d %s", code, body)
	}

	// Confirm before re-enroll: overview grade is good, fleet software includes this server.
	code, body := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview before reenroll: %d %s", code, body)
	}
	var ov shared.HealthOverviewResponse
	_ = json.Unmarshal([]byte(body), &ov)
	if len(ov.Servers) != 1 || ov.Servers[0].Grade != shared.HealthGradeGood || ov.Servers[0].StaleAfterReenroll {
		t.Fatalf("expected good non-stale summary before reenroll, got %+v", ov.Servers)
	}

	// Re-enroll server (simulating OS reinstall).
	newAuth := reenrollTestServer(t, p, id)
	srvAfter, _ := p.store.Server(id)
	if srvAfter.EnrollGeneration <= srv.EnrollGeneration {
		t.Fatalf("expected EnrollGeneration to increment on reenroll: before=%d after=%d", srv.EnrollGeneration, srvAfter.EnrollGeneration)
	}
	srvAfter.AgentVersion = "0.6.37"
	_ = p.store.PutServer(srvAfter)
	newToken := strings.TrimPrefix(newAuth["Authorization"], "Bearer ")

	// 1. GET /api/health must show grade=unscanned + staleAfterReenroll=true (NEVER good!).
	code, body = healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview after reenroll: %d %s", code, body)
	}
	ov = shared.HealthOverviewResponse{}
	_ = json.Unmarshal([]byte(body), &ov)
	if len(ov.Servers) != 1 || ov.Servers[0].Grade != shared.HealthGradeUnscanned || !ov.Servers[0].StaleAfterReenroll {
		t.Fatalf("expected unscanned + staleAfterReenroll after reenroll, got %+v", ov.Servers)
	}

	// 2. GET /api/servers/{id}/health must show grade=unscanned + staleAfterReenroll=true,
	// while still exposing the historical ignore for review.
	code, body = healthAPICall(p, "GET", "/api/servers/"+id+"/health", nil)
	if code != 200 {
		t.Fatalf("detail after reenroll: %d %s", code, body)
	}
	var det shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &det)
	if det.Grade != shared.HealthGradeUnscanned || !det.StaleAfterReenroll {
		t.Fatalf("expected unscanned + staleAfterReenroll on detail, got grade=%q stale=%v", det.Grade, det.StaleAfterReenroll)
	}
	// Adding a new ignore or baseline on a stale report is blocked (409), while DELETE ignore works.
	if code, _ := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "ssh.max_auth_tries",
		"reason":        "should block",
		"days":          7,
		"reportVersion": det.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 409 {
		t.Fatalf("expected 409 adding ignore on stale report, got %d", code)
	}
	staleIgnoreVersion := ""
	for _, c := range det.Checks {
		if c.ID == "ssh.password_auth" && c.Ignore != nil {
			staleIgnoreVersion = c.Ignore.Version
		}
	}
	if staleIgnoreVersion == "" {
		t.Fatalf("expected historical ignore version on stale report checks: %+v", det.Checks)
	}
	if code, _ := healthAPICall(p, "DELETE", "/api/servers/"+id+"/health/ignores/ssh.password_auth?version="+staleIgnoreVersion, nil); code != 200 {
		t.Fatalf("expected DELETE ignore to remain allowed for review after reenroll, got %d", code)
	}

	// 3. GET /api/health/software must exclude the stale pre-reenroll report.
	code, body = healthAPICall(p, "GET", "/api/health/software", nil)
	if code != 200 {
		t.Fatalf("fleet software: %d %s", code, body)
	}
	var sw shared.HealthFleetSoftwareResponse
	_ = json.Unmarshal([]byte(body), &sw)
	if sw.ScannedServers != 0 {
		t.Fatalf("expected stale report excluded from fleet software, got ScannedServers=%d", sw.ScannedServers)
	}

	// 4. Original SSH key baseline is PRESERVED (not wiped/re-initialized silently):
	// a new scan on the reinstalled host with a different key flags it as untrusted!
	now2 := now.Add(10 * time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	facts2 := cleanPhaseCFacts(now2)
	facts2.SSH.Keys.Keys = []shared.HealthAuthorizedKey{
		{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:NewHostKey2"},
	}
	facts2.SSH.Keys.TotalKeys = 1
	uploadHealthFactsForServer(t, p, id, newToken, facts2, now2, "40000000000000000000000000000002")

	code, body = healthAPICall(p, "GET", "/api/servers/"+id+"/health", nil)
	if code != 200 {
		t.Fatalf("detail after fresh scan: %d %s", code, body)
	}
	det = shared.ServerHealthReport{}
	_ = json.Unmarshal([]byte(body), &det)
	if det.StaleAfterReenroll {
		t.Fatal("expected staleAfterReenroll=false after new scan on re-enrolled host")
	}
	if det.Grade != shared.HealthGradeHigh {
		t.Fatalf("expected high grade because preserved baseline flags NewHostKey2, got %q", det.Grade)
	}
}

// Item 7: queueApplyLocked and agentEnroll must be atomic across revision, ReapplyPending,
// supersede, operation insert, and enrollment token consumption so failures remain retryable.
func TestQueueApplyAndEnrollRollBackAtomicallyOnFailure(t *testing.T) {
	p := newTestMui(t)
	id, auth := p.enroll("atomic-tx-srv")
	p.newAgent(auth)

	// Create a node and let initial apply sit in queued state.
	code, created, _ := p.do("POST", "/api/nodes", map[string]any{
		"serverId":      id,
		"name":          "atomic-node",
		"protocol":      "snell",
		"port":          25555,
		"snellPort":     25556,
		"shadowTlsHost": "example.com",
		"enabled":       true,
	}, nil)
	if code != 201 {
		t.Fatalf("create node: %d %v", code, created)
	}
	// Mark ReapplyPending=true and snapshot current state before fault injection.
	srvBefore, _ := p.store.Server(id)
	srvBefore.ReapplyPending = true
	srvBefore.UFWStatus = "active"
	_ = p.store.PutServer(srvBefore)

	var queuedBefore int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_operations WHERE server_id=$1 AND claimed_at=0`, id).Scan(&queuedBefore)
	if queuedBefore != 1 {
		t.Fatalf("expected 1 queued op before fault, got %d", queuedBefore)
	}

	// Fault 1: Fail INSERT into mui_operations via SQLite trigger.
	if _, err := p.store.DB.Exec(`CREATE TRIGGER fail_op_insert BEFORE INSERT ON mui_operations BEGIN SELECT RAISE(ABORT, 'simulated op insert failure'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := p.app.queueApply(id, "nodes.apply"); err == nil {
		t.Fatal("expected queueApply to fail when op insert trigger aborts")
	}
	// Revision, ReapplyPending, and prior queued op MUST all be untouched!
	srvAfterFail, _ := p.store.Server(id)
	if srvAfterFail.Revision != srvBefore.Revision || !srvAfterFail.ReapplyPending {
		t.Fatalf("failed queueApply mutated server state! before=%+v after=%+v", srvBefore, srvAfterFail)
	}
	var queuedAfterFail int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_operations WHERE server_id=$1 AND claimed_at=0`, id).Scan(&queuedAfterFail)
	if queuedAfterFail != 1 {
		t.Fatalf("failed queueApply superseded old queued op! queued=%d", queuedAfterFail)
	}

	// Remove trigger and retry -> succeeds cleanly with exactly 1 active queued op.
	if _, err := p.store.DB.Exec(`DROP TRIGGER fail_op_insert`); err != nil {
		t.Fatal(err)
	}
	if err := p.app.queueApply(id, "nodes.apply"); err != nil {
		t.Fatalf("retry queueApply after fault cleared: %v", err)
	}
	srvAfterOK, _ := p.store.Server(id)
	if srvAfterOK.Revision != srvBefore.Revision+1 || srvAfterOK.ReapplyPending {
		t.Fatalf("expected revision+1 and ReapplyPending=false after retry, got %+v", srvAfterOK)
	}
	var queuedAfterOK int
	_ = p.store.DB.QueryRow(`SELECT COUNT(*) FROM mui_operations WHERE server_id=$1 AND claimed_at=0`, id).Scan(&queuedAfterOK)
	if queuedAfterOK != 1 {
		t.Fatalf("expected exactly 1 active queued op after retry, got %d", queuedAfterOK)
	}

	// Fault 2: Simulate DB failure inside agentEnroll's deployment reset (DELETE mui_server_applied).
	// Token MUST NOT be consumed, allowing retry with the exact same enroll token!
	code, guide, _ := p.do("POST", "/api/servers/"+id+"/enrollment", nil, nil)
	if code != 200 {
		t.Fatalf("issue enrollment token: %d %v", code, guide)
	}
	enrollToken := guide["enrollToken"].(string)
	genBefore := srvAfterOK.EnrollGeneration

	if _, err := p.store.DB.Exec(`CREATE TRIGGER fail_applied_delete BEFORE DELETE ON mui_server_applied BEGIN SELECT RAISE(ABORT, 'simulated applied delete failure'); END;`); err != nil {
		t.Fatal(err)
	}
	// Insert a dummy mui_server_applied row so BEFORE DELETE fires.
	if _, err := p.store.DB.Exec(`INSERT INTO mui_server_applied(server_id,data) VALUES($1,'{}')`, id); err != nil {
		t.Fatal(err)
	}
	code, _, _ = p.do("POST", "/agent/enroll", map[string]any{
		"serverId": id,
		"token":    enrollToken,
	}, nil)
	if code != 500 {
		t.Fatalf("expected 500 on simulated enroll reset failure, got %d", code)
	}
	// Verify enroll_hash was NOT consumed and EnrollGeneration did NOT advance!
	var enrollHash string
	_ = p.store.DB.QueryRow(`SELECT enroll_hash FROM mui_servers WHERE id=$1`, id).Scan(&enrollHash)
	if enrollHash == "" {
		t.Fatal("failed agentEnroll consumed enroll_hash instead of rolling back!")
	}
	srvCheck, _ := p.store.Server(id)
	if srvCheck.EnrollGeneration != genBefore {
		t.Fatalf("failed agentEnroll bumped EnrollGeneration from %d to %d", genBefore, srvCheck.EnrollGeneration)
	}

	// Drop trigger and retry with the EXACT SAME token -> must succeed!
	if _, err := p.store.DB.Exec(`DROP TRIGGER fail_applied_delete`); err != nil {
		t.Fatal(err)
	}
	code, enrolled, _ := p.do("POST", "/agent/enroll", map[string]any{
		"serverId": id,
		"token":    enrollToken,
	}, nil)
	if code != 200 || enrolled["agentToken"] == "" {
		t.Fatalf("retry agentEnroll with same token failed: %d %v", code, enrolled)
	}
}

// Item 8: Whole-system upgrade remediation defaults to dry-run and checks the COMPLETE
// candidate set (including non-security packages and truncated/legacy reports) for warnings.
func TestPatchSecurityRemediationCoversFullCandidateSetAndBoundaries(t *testing.T) {
	makeRoutine := func(n int) []shared.HealthPackageUpdate {
		out := make([]shared.HealthPackageUpdate, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, shared.HealthPackageUpdate{
				Name:      fmt.Sprintf("libpkg%d", i),
				Candidate: "2.0",
				Security:  true,
			})
		}
		return out
	}

	// 1. Boundary: 8 routine security updates + 1 non-security openssh-server ->
	// targeted install --only-upgrade ONLY touches those 8 packages, so no whole-system upgrade or SSHWarning.
	updates8 := append(makeRoutine(8), shared.HealthPackageUpdate{Name: "openssh-server", Candidate: "1:9.8p1", Security: false})
	r8 := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    len(updates8),
			SecurityUpdates: 8,
			Updates:         updates8,
		},
	})
	if r8.SSHWarning {
		t.Fatal("8 targeted routine packages should not trigger SSHWarning for unrelated non-security openssh-server")
	}
	if !strings.Contains(r8.Remediation.Debian, "apt-get install --only-upgrade libpkg0") {
		t.Fatalf("expected targeted install --only-upgrade for 8 routine pkgs, got %q", r8.Remediation.Debian)
	}

	// 2. Boundary: 9 routine security updates + 1 non-security openssh-server ->
	// switches to whole-system dry-run upgrade AND sets SSHWarning=true!
	updates9Mixed := append(makeRoutine(9), shared.HealthPackageUpdate{Name: "openssh-server", Candidate: "1:9.8p1", Security: false})
	r9Mixed := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    len(updates9Mixed),
			SecurityUpdates: 9,
			Updates:         updates9Mixed,
		},
	})
	if !r9Mixed.SSHWarning {
		t.Fatal("9 security + 1 non-security openssh-server whole-system upgrade MUST set SSHWarning=true")
	}
	if !strings.Contains(r9Mixed.Remediation.Debian, "sudo apt-get update && sudo apt-get -s upgrade") || !strings.Contains(r9Mixed.Remediation.Debian, "VNC") {
		t.Fatalf("expected dry-run -s upgrade + VNC warning for mixed whole-system upgrade, got %q", r9Mixed.Remediation.Debian)
	}

	// 3. Truncated report (e.g. 5 security updates listed, TotalUpdates=600 truncated) -> dry-run -s + VNC warning.
	rTrunc := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:   "apt",
			Simulated:        true,
			TotalUpdates:     600,
			SecurityUpdates:  20,
			UpdatesTruncated: true,
			Updates:          makeRoutine(5),
		},
	})
	if !strings.Contains(rTrunc.Remediation.Debian, "sudo apt-get update && sudo apt-get -s upgrade") || !strings.Contains(rTrunc.Remediation.Debian, "VNC") {
		t.Fatalf("truncated update set must default to dry-run -s + VNC warning, got %q", rTrunc.Remediation.Debian)
	}

	// 4. Legacy stored report with >8 routine security packages and NO Facts.Patches ->
	// buildServerHealthReport backfills dry-run -s upgrade + VNC warning!
	p := newTestMui(t)
	id, auth := p.enroll("legacy-no-facts-patches")
	p.newAgent(auth)
	now := time.Now().UTC()
	legacyChecks := []shared.HealthCheckResult{
		{
			ID:            "patch.security",
			Category:      shared.HealthCategoryPatch,
			Title:         "待安装的安全更新",
			Status:        shared.HealthStatusFail,
			Severity:      shared.HealthSeverityMedium,
			Summary:       "有 9 个待安装的安全更新",
			PackagesTotal: 9,
			Packages:      makeRoutine(9),
		},
	}
	srv, _ := p.store.Server(id)
	if err := p.store.SaveHealthEvaluation(id, now, "0.6.37", shared.HealthFacts{OSFamily: "debian"}, legacyChecks, nil, nil, srv.EnrollGeneration); err != nil {
		t.Fatal(err)
	}
	rep, err := p.app.buildServerHealthReport(srv)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Checks) != 1 || rep.Checks[0].Remediation == nil || !strings.Contains(rep.Checks[0].Remediation.Debian, "apt-get -s upgrade") || !strings.Contains(rep.Checks[0].Remediation.Debian, "VNC") {
		t.Fatalf("legacy report missing Facts.Patches must backfill dry-run + VNC warning, got %+v", rep.Checks)
	}
}

// Round 3 Item 1: Adding an ignore must require and verify the reportVersion snapshot shown
// when the admin opened the modal, rejecting stale snapshots on severity escalation, same-severity
// finding swaps, and post-reenroll fresh scans.
func TestHealthIgnoreRequiresMatchingReportVersionSnapshot(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	id, auth := p.enroll("ignore-snapshot-srv")
	p.newAgent(auth)
	srv, _ := p.store.Server(id)
	srv.AgentVersion = "0.6.37"
	srv.LastSeen = &now
	_ = p.store.PutServer(srv)
	token := strings.TrimPrefix(auth["Authorization"], "Bearer ")

	makeRiskyFacts := func(ts time.Time, port int, proc string) shared.HealthFacts {
		f := cleanPhaseCFacts(ts)
		f.Exposure.UFWInstalled = true
		f.Exposure.UFWStatus = "active"
		f.Exposure.UFWDefaultIncoming = "deny"
		f.Exposure.ListenersChecked = true
		f.Exposure.Listeners = []shared.IDSListenPort{
			{Proto: "tcp", Address: "0.0.0.0", Port: port, Process: proc},
		}
		f.Exposure.UFWRules = []shared.HealthUFWRule{
			{RuleNumber: 1, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: port, PortTo: port, Protos: []string{"tcp"}},
		}
		return f
	}

	// Scan 1: PostgreSQL exposed (high). Admin opens ignore modal and captures rep1.ReportVersion.
	uploadHealthFactsForServer(t, p, id, token, makeRiskyFacts(now, 5432, "postgres"), now, "70000000000000000000000000000001")
	code, body := healthAPICall(p, "GET", "/api/servers/"+id+"/health", nil)
	if code != 200 {
		t.Fatalf("get rep1: %d %s", code, body)
	}
	var rep1 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep1)
	if rep1.Grade != shared.HealthGradeHigh || rep1.ReportVersion == "" {
		t.Fatalf("expected high grade and non-empty reportVersion, got grade=%q ver=%q", rep1.Grade, rep1.ReportVersion)
	}

	// Omitting reportVersion returns 400.
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId": "net.risky_service",
		"reason":  "missing version",
		"days":    30,
	}); code != 400 {
		t.Fatalf("missing reportVersion must return 400, got %d %s", code, resp)
	}

	// Scan 2: Unencrypted Docker API exposed (critical) arrives while modal is open.
	now2 := now.Add(time.Minute)
	p.app.healthNow = func() time.Time { return now2 }
	uploadHealthFactsForServer(t, p, id, token, makeRiskyFacts(now2, 2375, "dockerd"), now2, "70000000000000000000000000000002")

	// Submitting rep1's snapshot must fail with 409 and leave grade=critical (NOT good!).
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "net.risky_service",
		"reason":        "confirmed postgres",
		"days":          30,
		"reportVersion": rep1.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 409 {
		t.Fatalf("stale snapshot on severity escalation must return 409, got %d %s", code, resp)
	}
	code, body = healthAPICall(p, "GET", "/api/servers/"+id+"/health", nil)
	var rep2 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep2)
	if rep2.Grade != shared.HealthGradeCritical {
		t.Fatalf("grade must remain critical after rejected ignore, got %q", rep2.Grade)
	}

	// Scan 3: PostgreSQL (high) -> Scan 4: MySQL (high, SAME severity, different service).
	now3 := now2.Add(time.Minute)
	p.app.healthNow = func() time.Time { return now3 }
	uploadHealthFactsForServer(t, p, id, token, makeRiskyFacts(now3, 5432, "postgres"), now3, "70000000000000000000000000000003")
	verPg := latestHealthReportVersion(t, p, id)

	now4 := now3.Add(time.Minute)
	p.app.healthNow = func() time.Time { return now4 }
	uploadHealthFactsForServer(t, p, id, token, makeRiskyFacts(now4, 3306, "mysqld"), now4, "70000000000000000000000000000004")

	if code, resp := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "net.risky_service",
		"reason":        "confirmed postgres only",
		"days":          30,
		"reportVersion": verPg,
		"ignoreVersion": "r0:none",
	}); code != 409 {
		t.Fatalf("same-severity service swap must return 409, got %d %s", code, resp)
	}

	// Re-enroll + fresh scan with identical findings (MySQL high) still changes EnrollGeneration -> old reportVersion rejected!
	verBeforeReenroll := latestHealthReportVersion(t, p, id)
	newAuth := reenrollTestServer(t, p, id)
	now5 := now4.Add(time.Minute)
	p.app.healthNow = func() time.Time { return now5 }
	srvAfter, _ := p.store.Server(id)
	srvAfter.AgentVersion = "0.6.37"
	srvAfter.LastSeen = &now5
	_ = p.store.PutServer(srvAfter)
	newToken := strings.TrimPrefix(newAuth["Authorization"], "Bearer ")
	uploadHealthFactsForServer(t, p, id, newToken, makeRiskyFacts(now5, 3306, "mysqld"), now5, "70000000000000000000000000000005")

	if code, resp := healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "net.risky_service",
		"reason":        "pre-reenroll version",
		"days":          30,
		"reportVersion": verBeforeReenroll,
		"ignoreVersion": "r0:none",
	}); code != 409 {
		t.Fatalf("pre-reenroll reportVersion after fresh scan must return 409, got %d %s", code, resp)
	}

	// Matching latest reportVersion succeeds with 200 and lowers grade to good.
	verLatest := latestHealthReportVersion(t, p, id)
	code, body = healthAPICall(p, "POST", "/api/servers/"+id+"/health/ignores", map[string]any{
		"checkId":       "net.risky_service",
		"reason":        "verified mysql after reinstall",
		"days":          30,
		"reportVersion": verLatest,
		"ignoreVersion": "r0:none",
	})
	if code != 200 {
		t.Fatalf("matching reportVersion must succeed, got %d %s", code, body)
	}
	var repAfter shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &repAfter)
	if repAfter.Grade != shared.HealthGradeGood {
		t.Fatalf("expected grade=good after matching ignore, got %q", repAfter.Grade)
	}
}

// Round 3 Item 2: UFW destination-address rules (ToAddr) match wildcard and specific listeners,
// narrow DENY rules do not short-circuit wildcard listeners, unparsed inbound rules and unknown
// UFW app profiles yield unknown instead of pass, and host-only summary uses "可能对外开放".
func TestUFWDestinationAddressAndUnparsedRulesEvaluation(t *testing.T) {
	evalCase := func(lp shared.IDSListenPort, rules []shared.HealthUFWRule, unparsed int) shared.HealthCheckResult {
		return evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				ListenersChecked:   true,
				Listeners:          []shared.IDSListenPort{lp},
				UFWRules:           rules,
				UFWUnparsedRules:   unparsed,
			},
		}, healthEvalContext{})
	}

	// 1. Wildcard 0.0.0.0:5432 + UFW destination-specific rule "192.0.2.1 5432/tcp ALLOW IN Anywhere" -> fail (high) with "可能对外开放".
	rWild := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "192.0.2.1 5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}}},
		0,
	)
	if rWild.Status != shared.HealthStatusFail || rWild.Severity != shared.HealthSeverityHigh {
		t.Fatalf("wildcard listener + destination IP ALLOW must fail high, got %+v", rWild)
	}
	if !strings.Contains(rWild.Summary, "可能对外开放") || strings.Contains(rWild.Summary, "公网可访问") {
		t.Fatalf("host-only risky summary should say 可能对外开放, got %q", rWild.Summary)
	}

	// 2. Specific listener 192.0.2.1:5432 matches exact ToAddr and containing CIDR, does NOT match unrelated 10.0.0.5.
	rExact := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "192.0.2.1", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "192.0.2.1 5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}}},
		0,
	)
	if rExact.Status != shared.HealthStatusFail {
		t.Fatalf("exact ToAddr match must fail, got %+v", rExact)
	}
	rCIDR := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "192.0.2.1", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "192.0.2.0/24 5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.0/24", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}}},
		0,
	)
	if rCIDR.Status != shared.HealthStatusFail {
		t.Fatalf("CIDR ToAddr match must fail, got %+v", rCIDR)
	}
	rUnrelated := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "10.0.0.5", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "192.0.2.1 5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}}},
		0,
	)
	if rUnrelated.Status != shared.HealthStatusPass {
		t.Fatalf("unrelated listener IP must pass, got %+v", rUnrelated)
	}

	// 3. Narrow DENY (ToAddr=192.0.2.1) before broad ALLOW on wildcard 0.0.0.0:5432 must NOT short-circuit -> still fails!
	rNarrowDenyWild := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{
			{RuleNumber: 1, To: "192.0.2.1 5432/tcp", Action: "DENY", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			{RuleNumber: 2, To: "5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		},
		0,
	)
	if rNarrowDenyWild.Status != shared.HealthStatusFail {
		t.Fatalf("narrow DENY before broad ALLOW on wildcard listener must still fail, got %+v", rNarrowDenyWild)
	}
	// Same rules on specific listener 192.0.2.1:5432 DO stop at DENY -> pass.
	rNarrowDenyExact := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "192.0.2.1", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{
			{RuleNumber: 1, To: "192.0.2.1 5432/tcp", Action: "DENY", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			{RuleNumber: 2, To: "5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		},
		0,
	)
	if rNarrowDenyExact.Status != shared.HealthStatusPass {
		t.Fatalf("exact DENY before ALLOW on specific listener should pass, got %+v", rNarrowDenyExact)
	}

	// 4. Unparsed inbound UFW rule with no explicit ALLOW hit -> unknown (never pass!).
	rUnparsed := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 0, To: "80/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 80, PortTo: 80, Protos: []string{"tcp"}}},
		1,
	)
	if rUnparsed.Status != shared.HealthStatusUnknown {
		t.Fatalf("unparsed inbound UFW rule with no explicit risk must return unknown, got %+v", rUnparsed)
	}

	// 5. Unknown UFW app profile ALLOW IN Anywhere with risky listener -> unknown (never pass!),
	// while known safe profile OpenSSH still passes cleanly.
	rUnknownApp := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "CustomDB", App: "CustomDB", Action: "ALLOW", Direction: "IN", From: "Anywhere"}},
		0,
	)
	if rUnknownApp.Status != shared.HealthStatusUnknown {
		t.Fatalf("unknown UFW app profile with risky listener must return unknown, got %+v", rUnknownApp)
	}
	rOpenSSH := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 1, To: "OpenSSH", App: "OpenSSH", Action: "ALLOW", Direction: "IN", From: "Anywhere"}},
		0,
	)
	if rOpenSSH.Status != shared.HealthStatusPass {
		t.Fatalf("known safe OpenSSH app profile should still pass for postgres 5432, got %+v", rOpenSSH)
	}

	// 6. Unparsed inbound UFW rule WITH an explicit ALLOW hit -> still fails and mentions unparsed count.
	rUnparsedWithHit := evalCase(
		shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
		[]shared.HealthUFWRule{{RuleNumber: 0, To: "192.0.2.1 5432/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", ToAddr: "192.0.2.1", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}}},
		1,
	)
	if rUnparsedWithHit.Status != shared.HealthStatusFail || !strings.Contains(rUnparsedWithHit.Actual, "未能解析") {
		t.Fatalf("unparsed rule with explicit ALLOW hit should fail and disclose coverage limit, got %+v", rUnparsedWithHit)
	}
}

// Round 3 Item 3: SimulateOutputTruncated (>512 KiB raw stdout) must yield unknown (and incomplete
// overall grade) when 0 security updates were parsed, lower-bound wording + dry-run remediation when
// >=1 security updates were parsed, and stay distinct from post-count UpdatesTruncated.
func TestPatchSecuritySimulateOutputTruncatedEvaluation(t *testing.T) {
	// 1. Raw simulation output truncated with 0 parsed security updates -> unknown (and incomplete grade).
	rZero := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			TotalUpdates:            300,
			SecurityUpdates:         0,
			SimulateOutputTruncated: true,
		},
	})
	if rZero.Status != shared.HealthStatusUnknown {
		t.Fatalf("SimulateOutputTruncated with 0 security updates must return unknown, got %+v", rZero)
	}
	grade, _, _ := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "ssh.root_login", Status: shared.HealthStatusPass},
		rZero,
	})
	if grade != shared.HealthGradeIncomplete {
		t.Fatalf("patch.security=unknown must mark overall grade incomplete, got %q", grade)
	}

	// 2. Raw simulation output truncated with 1 parsed routine security update -> fail with lower-bound "至少"
	// and whole-system dry-run (-s) + VNC guidance instead of targeted single-package command.
	rSome := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			TotalUpdates:            300,
			SecurityUpdates:         1,
			SimulateOutputTruncated: true,
			Updates: []shared.HealthPackageUpdate{
				{Name: "libcurl4", Candidate: "7.88.1-10+deb12u8", Security: true},
			},
		},
	})
	if rSome.Status != shared.HealthStatusFail {
		t.Fatalf("SimulateOutputTruncated with 1 security update must fail, got %+v", rSome)
	}
	if !strings.Contains(rSome.Summary, "至少有 1 个") || !strings.Contains(rSome.Actual, "至少 1 个") {
		t.Fatalf("expected lower-bound 至少 wording in summary/actual, got summary=%q actual=%q", rSome.Summary, rSome.Actual)
	}
	if rSome.Remediation == nil || !strings.Contains(rSome.Remediation.Debian, "apt-get -s upgrade") || !strings.Contains(rSome.Remediation.Debian, "VNC") {
		t.Fatalf("expected dry-run -s + VNC warning when SimulateOutputTruncated=true, got %+v", rSome.Remediation)
	}

	// 3. Complete simulation output with upload-list trimming (UpdatesTruncated=true, SimulateOutputTruncated=false):
	// exact counts are known (no "至少"), while remediation still uses dry-run -s because full package list was trimmed.
	rUploadTrim := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			TotalUpdates:            510,
			SecurityUpdates:         2,
			UpdatesTruncated:        true,
			SimulateOutputTruncated: false,
			Updates: []shared.HealthPackageUpdate{
				{Name: "libcurl4", Candidate: "7.88.1-10+deb12u8", Security: true},
				{Name: "libssl3", Candidate: "3.0.15-1~deb12u1", Security: true},
			},
		},
	})
	if rUploadTrim.Status != shared.HealthStatusFail {
		t.Fatalf("expected fail for complete count with upload trim, got %+v", rUploadTrim)
	}
	if strings.Contains(rUploadTrim.Summary, "至少") || !strings.Contains(rUploadTrim.Summary, "有 2 个待安装的安全更新") {
		t.Fatalf("complete count with upload trim must report exact count (not 至少), got %q", rUploadTrim.Summary)
	}
}

// Round 4 Item 1: Interface-scoped DENY must not mask ALLOW on another interface,
// all-interface DENY still shadows single-interface ALLOW, loopback matching is exact ("lo" only),
// and legacy text-only interface suppression returns unknown instead of silently passing.
func TestUFWInterfaceScopedRulesAndLegacyTextFallback(t *testing.T) {
	evalCase := func(defIn string, rules []shared.HealthUFWRule) shared.HealthCheckResult {
		return evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: defIn,
				ListenersChecked:   true,
				Listeners: []shared.IDSListenPort{
					{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
				},
				UFWRules: rules,
			},
		}, healthEvalContext{})
	}

	// 1. Exact repro: DENY on eth0 then ALLOW on eth1 -> MUST FAIL (eth0 DENY does not protect eth1).
	rCrossIface := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on eth0", InInterface: "eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "5432/tcp on eth1", InInterface: "eth1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rCrossIface.Status != shared.HealthStatusFail || rCrossIface.Severity != shared.HealthSeverityHigh {
		t.Fatalf("DENY on eth0 followed by ALLOW on eth1 must fail high, got %+v", rCrossIface)
	}

	// 2. All-interface DENY followed by single-interface ALLOW on eth1 -> PASS.
	rAllDenyFirst := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "5432/tcp on eth1", InInterface: "eth1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rAllDenyFirst.Status != shared.HealthStatusPass {
		t.Fatalf("all-interface DENY before eth1 ALLOW must pass, got %+v", rAllDenyFirst)
	}

	// 3. Structured same-interface DENY on eth0 followed by ALLOW on eth0 -> PASS.
	rSameIface := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on eth0", InInterface: "eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "5432/tcp on eth0", InInterface: "eth0", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rSameIface.Status != shared.HealthStatusPass {
		t.Fatalf("same-interface structured DENY before ALLOW must pass, got %+v", rSameIface)
	}

	// 4. Single-interface DENY on eth0 with defaultIncoming=allow -> FAIL (other interfaces still open).
	rSingleDenyDefAllow := evalCase("allow", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on eth0", InInterface: "eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rSingleDenyDefAllow.Status != shared.HealthStatusFail {
		t.Fatalf("eth0-only DENY with default allow must still fail, got %+v", rSingleDenyDefAllow)
	}

	// 5. Legacy report (InInterface==""): cross-interface eth0 DENY + eth1 ALLOW still fails;
	// same-interface text-only eth0 DENY + eth0 ALLOW returns unknown (never silently passes);
	// malformed/truncated "on" returns unknown.
	rLegacyCross := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "5432/tcp on eth1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rLegacyCross.Status != shared.HealthStatusFail {
		t.Fatalf("legacy cross-interface DENY eth0 + ALLOW eth1 must fail, got %+v", rLegacyCross)
	}
	rLegacySame := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "5432/tcp on eth0", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rLegacySame.Status != shared.HealthStatusUnknown {
		t.Fatalf("legacy text-only interface suppression must return unknown, got %+v", rLegacySame)
	}
	rLegacyMalformed := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rLegacyMalformed.Status != shared.HealthStatusUnknown {
		t.Fatalf("malformed legacy 'on' rule must return unknown, got %+v", rLegacyMalformed)
	}

	// 6. Exact loopback interface matching: "lo" is skipped (pass), "lo0" and "local0" are NOT loopback (fail).
	rLoopbackExact := evalCase("deny", []shared.HealthUFWRule{
		{RuleNumber: 1, To: "5432/tcp on lo", InInterface: "lo", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rLoopbackExact.Status != shared.HealthStatusPass {
		t.Fatalf("exact lo interface ALLOW must pass, got %+v", rLoopbackExact)
	}
	for _, nonLo := range []string{"lo0", "local0"} {
		rNonLo := evalCase("deny", []shared.HealthUFWRule{
			{RuleNumber: 1, To: "5432/tcp on " + nonLo, InInterface: nonLo, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		})
		if rNonLo.Status != shared.HealthStatusFail {
			t.Fatalf("non-loopback interface %q must fail (not matched as lo), got %+v", nonLo, rNonLo)
		}
		// Legacy text-only check as well (must not substring-match " on lo" inside " on lo0"!).
		rNonLoLegacy := evalCase("deny", []shared.HealthUFWRule{
			{RuleNumber: 1, To: "5432/tcp on " + nonLo, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		})
		if rNonLoLegacy.Status != shared.HealthStatusFail {
			t.Fatalf("legacy non-loopback interface %q must fail, got %+v", nonLo, rNonLoLegacy)
		}
	}
}

// Round 4 Item 2: On wildcard listeners, track denied destination IP sets per interface scope so
// completely shadowed ALLOW rules pass, while partially overlapping or disjoint ALLOW rules still fail.
func TestUFWDestinationPrefixShadowingOnWildcardListener(t *testing.T) {
	evalV4 := func(rules []shared.HealthUFWRule) shared.HealthCheckResult {
		return evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				ListenersChecked:   true,
				Listeners: []shared.IDSListenPort{
					{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"},
				},
				UFWRules: rules,
			},
		}, healthEvalContext{})
	}

	// 1. Completely covered: DENY 192.0.2.0/24 then ALLOW 192.0.2.1 -> PASS.
	rCovered := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/24 5432/tcp", ToAddr: "192.0.2.0/24", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "192.0.2.1 5432/tcp", ToAddr: "192.0.2.1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rCovered.Status != shared.HealthStatusPass {
		t.Fatalf("ALLOW completely covered by earlier DENY /24 must pass, got %+v", rCovered)
	}

	// 2. Covered by union of two adjacent halves: DENY /25 + DENY /25 then ALLOW /24 -> PASS.
	rMerged := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/25 5432/tcp", ToAddr: "192.0.2.0/25", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "192.0.2.128/25 5432/tcp", ToAddr: "192.0.2.128/25", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 3, To: "192.0.2.0/24 5432/tcp", ToAddr: "192.0.2.0/24", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rMerged.Status != shared.HealthStatusPass {
		t.Fatalf("ALLOW covered by union of two adjacent DENY halves must pass, got %+v", rMerged)
	}

	// 3. Partial overlap: DENY 192.0.2.0/25 then ALLOW 192.0.2.0/24 -> FAIL (upper /25 remains exposed).
	rPartial := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/25 5432/tcp", ToAddr: "192.0.2.0/25", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "192.0.2.0/24 5432/tcp", ToAddr: "192.0.2.0/24", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rPartial.Status != shared.HealthStatusFail {
		t.Fatalf("partially overlapping DENY /25 + ALLOW /24 must fail, got %+v", rPartial)
	}

	// 4. Disjoint: DENY 192.0.2.0/24 then ALLOW 198.51.100.1 -> FAIL.
	rDisjoint := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/24 5432/tcp", ToAddr: "192.0.2.0/24", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "198.51.100.1 5432/tcp", ToAddr: "198.51.100.1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rDisjoint.Status != shared.HealthStatusFail {
		t.Fatalf("disjoint DENY + ALLOW must fail, got %+v", rDisjoint)
	}

	// 5. Same prefix across DIFFERENT interfaces still fails; same interface passes.
	rDiffIface := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/24 5432/tcp on eth0", ToAddr: "192.0.2.0/24", InInterface: "eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "192.0.2.1 5432/tcp on eth1", ToAddr: "192.0.2.1", InInterface: "eth1", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rDiffIface.Status != shared.HealthStatusFail {
		t.Fatalf("DENY /24 on eth0 + ALLOW host on eth1 must fail, got %+v", rDiffIface)
	}
	rSameIface := evalV4([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "192.0.2.0/24 5432/tcp on eth0", ToAddr: "192.0.2.0/24", InInterface: "eth0", Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "192.0.2.1 5432/tcp on eth0", ToAddr: "192.0.2.1", InInterface: "eth0", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rSameIface.Status != shared.HealthStatusPass {
		t.Fatalf("DENY /24 on eth0 + ALLOW host on eth0 must pass, got %+v", rSameIface)
	}

	// 6. IPv6 prefix shadowing: covered passes, partial overlap fails.
	evalV6 := func(rules []shared.HealthUFWRule) shared.HealthCheckResult {
		return evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				ListenersChecked:   true,
				Listeners: []shared.IDSListenPort{
					{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres"},
				},
				UFWRules: rules,
			},
		}, healthEvalContext{})
	}
	rV6Covered := evalV6([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "2001:db8::/64 5432/tcp", ToAddr: "2001:db8::/64", V6: true, Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "2001:db8::1 5432/tcp", ToAddr: "2001:db8::1", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rV6Covered.Status != shared.HealthStatusPass {
		t.Fatalf("IPv6 covered ALLOW must pass, got %+v", rV6Covered)
	}
	rV6Partial := evalV6([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "2001:db8::/65 5432/tcp", ToAddr: "2001:db8::/65", V6: true, Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "2001:db8::/64 5432/tcp", ToAddr: "2001:db8::/64", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	})
	if rV6Partial.Status != shared.HealthStatusFail {
		t.Fatalf("IPv6 partially covered ALLOW must fail, got %+v", rV6Partial)
	}
}

// Round 4 Item 3: Per-ignore version prevents two tabs holding the same report from overwriting
// each other's ignore duration or deleting a newly updated ignore, while idempotent retries keep
// original expiration and distinct checks remain independent.
func TestHealthIgnorePerRecordOptimisticConcurrency(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	facts := cleanPhaseCFacts(now)
	facts.SSH.Global["passwordauthentication"] = "yes"
	facts.Patches.UnattendedUpgradesInstalled = false
	srv := seedHealthServerAndUpload(t, p, "srv-ig-conc", "ig-conc-tok", facts, now, "80000000000000000000000000000001")
	repVer := latestHealthReportVersion(t, p, srv.ID)

	// 1. Tab A creates a 7-day ignore on ssh.password_auth (ignoreVersion="r0:none").
	code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "temporary maintenance",
		"days":          7,
		"reportVersion": repVer,
		"ignoreVersion": "r0:none",
	})
	if code != 200 {
		t.Fatalf("tab A add 7d ignore: %d %s", code, body)
	}
	var repA shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &repA)
	var igA *shared.HealthIgnoreInfo
	for _, c := range repA.Checks {
		if c.ID == "ssh.password_auth" {
			igA = c.Ignore
		}
	}
	if igA == nil || igA.Version != "r1:active" {
		t.Fatalf("expected r1:active ignore version after add, got %+v", igA)
	}

	// 2. Tab B (still holding same reportVersion and stale ignoreVersion="r0:none") attempts 365 days -> 409 Conflict!
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "temporary maintenance",
		"days":          365,
		"reportVersion": repVer,
		"ignoreVersion": "r0:none",
	}); code != 409 {
		t.Fatalf("stale tab B conflicting duration must return 409, got %d %s", code, resp)
	}
	storedAfterConflict, _ := p.store.GetHealthIgnore(srv.ID, "ssh.password_auth")
	if storedAfterConflict == nil || !storedAfterConflict.Until.Equal(igA.Until) {
		t.Fatalf("conflicting tab B must not overwrite 7d expiration: want %s got %+v", igA.Until, storedAfterConflict)
	}

	// 3. Idempotent retry of the exact same 7-day request 5 minutes later returns 200 AND preserves original Until!
	p.app.healthNow = func() time.Time { return now.Add(5 * time.Minute) }
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "temporary maintenance",
		"days":          7,
		"reportVersion": repVer,
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("idempotent duplicate submission must return 200, got %d %s", code, resp)
	}
	storedAfterRetry, _ := p.store.GetHealthIgnore(srv.ID, "ssh.password_auth")
	if storedAfterRetry == nil || !storedAfterRetry.Until.Equal(igA.Until) || !storedAfterRetry.CreatedAt.Equal(igA.CreatedAt) {
		t.Fatalf("idempotent retry must preserve original Until/CreatedAt: want %s/%s got %+v", igA.Until, igA.CreatedAt, storedAfterRetry)
	}

	// 4. Independent check (patch.auto) can still be ignored with the same reportVersion!
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "patch.auto",
		"reason":        "manual patch window",
		"days":          30,
		"reportVersion": repVer,
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("independent check ignore should succeed: %d %s", code, resp)
	}

	// 5. DELETE requires version (400 if missing), rejects stale version (409), succeeds on matching version (200).
	if code, resp := healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth", nil); code != 400 {
		t.Fatalf("DELETE without version must return 400, got %d %s", code, resp)
	}
	if code, resp := healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth?version=deadbeef", nil); code != 409 {
		t.Fatalf("DELETE with stale version must return 409, got %d %s", code, resp)
	}
	code, delBody := healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth?version="+igA.Version, nil)
	if code != 200 {
		t.Fatalf("DELETE with matching version must return 200, got %d %s", code, delBody)
	}
	var repAfterDel shared.ServerHealthReport
	_ = json.Unmarshal([]byte(delBody), &repAfterDel)
	revokedVer := ""
	for _, c := range repAfterDel.Checks {
		if c.ID == "ssh.password_auth" {
			revokedVer = c.IgnoreVersion
		}
	}
	if revokedVer != "r2:revoked" {
		t.Fatalf("expected r2:revoked after DELETE, got %q", revokedVer)
	}

	// Re-create with refreshed version ("r2:revoked") -> gets r3:active; old r1:active DELETE must return 409.
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "new approval",
		"days":          30,
		"reportVersion": repVer,
		"ignoreVersion": revokedVer,
	})
	if code != 200 {
		t.Fatalf("re-create 30d ignore: %d %s", code, body)
	}
	if code, resp := healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth?version="+igA.Version, nil); code != 409 {
		t.Fatalf("stale tab DELETE with old ignore version must return 409, got %d %s", code, resp)
	}
}

// Round 4 Item 4: pkg.update_available must return unknown (not pass) when simulation stdout was
// truncated and no non-security watched update was found, report lower-bound wording when hits exist,
// and keep passing normally when only the post-count upload list was trimmed (UpdatesTruncated).
func TestPkgUpdateAvailableRespectsSimulateOutputTruncated(t *testing.T) {
	// 1. SimulateOutputTruncated=true + 0 watched non-security hits -> unknown (NOT pass).
	rZero := evalPkgUpdateAvailable(shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			PackagesChecked: true,
			Packages: []shared.HealthPackageVersion{
				{Name: "nginx", Version: "1.24.0-1"},
			},
		},
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			SimulateOutputTruncated: true,
		},
	})
	if rZero.Status != shared.HealthStatusUnknown {
		t.Fatalf("SimulateOutputTruncated with 0 hits must return unknown, got %+v", rZero)
	}

	// 2. SimulateOutputTruncated=true + 1 watched non-security hit -> fail (info) with lower-bound "至少".
	rHit := evalPkgUpdateAvailable(shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			PackagesChecked: true,
			Packages: []shared.HealthPackageVersion{
				{Name: "nginx", Version: "1.24.0-1", Candidate: "1.24.0-2", CandidateSecurity: false},
			},
		},
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			SimulateOutputTruncated: true,
		},
	})
	if rHit.Status != shared.HealthStatusFail || rHit.Severity != shared.HealthSeverityInfo {
		t.Fatalf("SimulateOutputTruncated with 1 hit must fail info, got %+v", rHit)
	}
	if !strings.Contains(rHit.Summary, "至少有 1 个") || !strings.Contains(rHit.Actual, "512 KB") {
		t.Fatalf("expected lower-bound wording in summary/actual, got summary=%q actual=%q", rHit.Summary, rHit.Actual)
	}

	// 3. Complete simulation output with upload-list trimming (UpdatesTruncated=true, SimulateOutputTruncated=false) -> pass!
	rCompleteTrim := evalPkgUpdateAvailable(shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			PackagesChecked: true,
			Packages: []shared.HealthPackageVersion{
				{Name: "nginx", Version: "1.24.0-1"},
			},
		},
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			Simulated:               true,
			UpdatesTruncated:        true,
			SimulateOutputTruncated: false,
		},
	})
	if rCompleteTrim.Status != shared.HealthStatusPass {
		t.Fatalf("complete simulation with only upload trim should pass, got %+v", rCompleteTrim)
	}
}

// Round 5 Item 1: Persisted per-check revision tombstones prevent delayed/replayed
// pre-revocation or pre-expiry ignore submissions from silently re-enabling an ignore.
func TestHealthIgnoreRevokeAndExpiryPreventStaleReplay(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	facts := cleanPhaseCFacts(now)
	facts.SSH.Global["passwordauthentication"] = "yes"
	facts.Patches.UnattendedUpgradesInstalled = false
	srv := seedHealthServerAndUpload(t, p, "srv-ig-aba", "ig-aba-tok", facts, now, "90000000000000000000000000000001")

	getReport := func() shared.ServerHealthReport {
		t.Helper()
		code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
		if code != 200 {
			t.Fatalf("GET health: %d %s", code, body)
		}
		var rep shared.ServerHealthReport
		_ = json.Unmarshal([]byte(body), &rep)
		return rep
	}
	checkVer := func(rep shared.ServerHealthReport, checkID string) string {
		for _, c := range rep.Checks {
			if c.ID == checkID {
				return c.IgnoreVersion
			}
		}
		return ""
	}

	rep0 := getReport()
	if ver := checkVer(rep0, "ssh.password_auth"); ver != "r0:none" {
		t.Fatalf("expected initial ignoreVersion r0:none, got %q", ver)
	}

	// Step 1: Ignore ssh.password_auth for 7 days.
	origPayload := map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "initial 7d approval",
		"days":          7,
		"reportVersion": rep0.ReportVersion,
		"ignoreVersion": "r0:none",
	}
	code, body := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", origPayload)
	if code != 200 {
		t.Fatalf("step 1 add ignore: %d %s", code, body)
	}
	var rep1 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep1)
	if rep1.Grade != shared.HealthGradeGood || checkVer(rep1, "ssh.password_auth") != "r1:active" {
		t.Fatalf("step 1 unexpected report: grade=%q ver=%q", rep1.Grade, checkVer(rep1, "ssh.password_auth"))
	}

	// Step 2: 1 minute later, cancel the ignore with matching r1:active -> grade returns to medium, version r2:revoked.
	p.app.healthNow = func() time.Time { return now.Add(time.Minute) }
	code, body = healthAPICall(p, "DELETE", "/api/servers/"+srv.ID+"/health/ignores/ssh.password_auth?version=r1:active", nil)
	if code != 200 {
		t.Fatalf("step 2 cancel ignore: %d %s", code, body)
	}
	var rep2 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep2)
	if rep2.Grade != shared.HealthGradeMedium || checkVer(rep2, "ssh.password_auth") != "r2:revoked" {
		t.Fatalf("step 2 unexpected report: grade=%q ver=%q", rep2.Grade, checkVer(rep2, "ssh.password_auth"))
	}

	// Step 3: 1 minute later, replay Step 1's exact original request -> MUST return 409 and keep alert visible!
	p.app.healthNow = func() time.Time { return now.Add(2 * time.Minute) }
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", origPayload); code != 409 {
		t.Fatalf("step 3 delayed replay after revoke must return 409, got %d %s", code, resp)
	}
	repAfterReplay := getReport()
	if repAfterReplay.Grade != shared.HealthGradeMedium {
		t.Fatalf("grade must stay medium after rejected replay, got %q", repAfterReplay.Grade)
	}

	// Step 4: Refreshing and submitting with r2:revoked succeeds (r3:active) and returns grade to good.
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "fresh approval after revoke",
		"days":          7,
		"reportVersion": repAfterReplay.ReportVersion,
		"ignoreVersion": checkVer(repAfterReplay, "ssh.password_auth"),
	})
	if code != 200 {
		t.Fatalf("step 4 fresh ignore after revoke: %d %s", code, body)
	}
	var rep3 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep3)
	if rep3.Grade != shared.HealthGradeGood || checkVer(rep3, "ssh.password_auth") != "r3:active" {
		t.Fatalf("step 4 unexpected report: grade=%q ver=%q", rep3.Grade, checkVer(rep3, "ssh.password_auth"))
	}

	// Step 5: Advance past 7-day expiry -> check shows r3:expired, grade=medium;
	// stale requests referencing r0:none, r2:revoked, or r3:active MUST all return 409!
	expiredNow := now.Add(8 * 24 * time.Hour)
	p.app.healthNow = func() time.Time { return expiredNow }
	repExpired := getReport()
	if repExpired.Grade != shared.HealthGradeMedium || checkVer(repExpired, "ssh.password_auth") != "r3:expired" {
		t.Fatalf("step 5 expired report unexpected: grade=%q ver=%q", repExpired.Grade, checkVer(repExpired, "ssh.password_auth"))
	}
	for _, staleVer := range []string{"r0:none", "r2:revoked", "r3:active"} {
		if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
			"checkId":       "ssh.password_auth",
			"reason":        "fresh approval after revoke",
			"days":          7,
			"reportVersion": repExpired.ReportVersion,
			"ignoreVersion": staleVer,
		}); code != 409 {
			t.Fatalf("stale version %q after expiry must return 409, got %d %s", staleVer, code, resp)
		}
	}

	// Fresh confirmation with r3:expired succeeds -> r4:active; immediate duplicate with r3:expired is idempotent!
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "renewed after expiry",
		"days":          30,
		"reportVersion": repExpired.ReportVersion,
		"ignoreVersion": "r3:expired",
	})
	if code != 200 {
		t.Fatalf("renew with r3:expired: %d %s", code, body)
	}
	stored4, _ := p.store.GetHealthIgnore(srv.ID, "ssh.password_auth")
	p.app.healthNow = func() time.Time { return expiredNow.Add(3 * time.Minute) }
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "ssh.password_auth",
		"reason":        "renewed after expiry",
		"days":          30,
		"reportVersion": repExpired.ReportVersion,
		"ignoreVersion": "r3:expired",
	}); code != 200 {
		t.Fatalf("idempotent retry while r4:active should return 200, got %d %s", code, resp)
	}
	stored4After, _ := p.store.GetHealthIgnore(srv.ID, "ssh.password_auth")
	if !stored4After.Until.Equal(stored4.Until) || stored4After.Revision != 4 {
		t.Fatalf("idempotent retry mutated ignore: before=%+v after=%+v", stored4, stored4After)
	}

	// Step 6: Independent check (patch.auto) still accepts r0:none unaffected by ssh.password_auth revisions!
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "patch.auto",
		"reason":        "independent check",
		"days":          7,
		"reportVersion": repExpired.ReportVersion,
		"ignoreVersion": "r0:none",
	}); code != 200 {
		t.Fatalf("independent check ignore should succeed: %d %s", code, resp)
	}
}

// Round 5 Item 3: IPv4-mapped IPv6 prefixes (/96, /104, /120, /128) must retain IPv6
// bitwidth in 128-bit coordinate space, and IPv6 wildcard listeners must exclude ::ffff:127.0.0.0/104
// without removing unrelated ::7f00:0.
func TestIPv4MappedIPv6PrefixesAndLoopbackExclusion(t *testing.T) {
	// 1. Verify exact interval bounds for /96, /104, /120, /128 mapped IPv6 prefixes.
	cases := []struct {
		cidr      string
		wantStart string
		wantEnd   string
	}{
		{"::ffff:0:0/96", "::ffff:0.0.0.0", "::ffff:255.255.255.255"},
		{"::ffff:127.0.0.0/104", "::ffff:127.0.0.0", "::ffff:127.255.255.255"},
		{"::ffff:192.0.2.0/120", "::ffff:192.0.2.0", "::ffff:192.0.2.255"},
		{"::ffff:192.0.2.1/128", "::ffff:192.0.2.1", "::ffff:192.0.2.1"},
	}
	for _, tc := range cases {
		iv, isV6 := ipIntervalFromPrefix(netip.MustParsePrefix(tc.cidr))
		if !isV6 {
			t.Fatalf("%s: expected isV6=true", tc.cidr)
		}
		ws, _ := ip128FromAddr(netip.MustParseAddr(tc.wantStart))
		we, _ := ip128FromAddr(netip.MustParseAddr(tc.wantEnd))
		if iv.start != ws || iv.end != we {
			t.Fatalf("%s: got [%+v, %+v], want [%+v, %+v]", tc.cidr, iv.start, iv.end, ws, we)
		}
	}

	// 2. Wildcard IPv6 listener domain excludes ::1 and ::ffff:127.0.0.1, while KEEPING ::7f00:0 and ::ffff:192.0.2.1.
	dom := listenerIPDomain(shared.IDSListenPort{Proto: "tcp6", Address: "::", Port: 5432}, true)
	containsAddr := func(addr string) bool {
		v, _ := ip128FromAddr(netip.MustParseAddr(addr))
		return len(ipSetIntersect(dom, ipRangeSet{{start: v, end: v}})) > 0
	}
	if containsAddr("::1") {
		t.Fatal("IPv6 wildcard domain must exclude ::1")
	}
	if containsAddr("::ffff:127.0.0.1") || containsAddr("::ffff:127.0.0.0") || containsAddr("::ffff:127.255.255.255") {
		t.Fatal("IPv6 wildcard domain must exclude ::ffff:127.0.0.0/104")
	}
	if !containsAddr("::7f00:0") {
		t.Fatal("IPv6 wildcard domain must NOT accidentally exclude ::7f00:0")
	}
	if !containsAddr("::ffff:192.0.2.1") {
		t.Fatal("IPv6 wildcard domain must retain non-loopback ::ffff:192.0.2.1")
	}

	// 3. UFW evaluation end-to-end with IPv4-mapped IPv6 prefixes and ::7f00:0.
	evalV6 := func(rules []shared.HealthUFWRule) shared.HealthCheckResult {
		return evalNetRiskyService(shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				ListenersChecked:   true,
				Listeners: []shared.IDSListenPort{
					{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres"},
				},
				UFWRules: rules,
			},
		}, healthEvalContext{})
	}
	// DENY ::ffff:192.0.2.0/120 covers ALLOW ::ffff:192.0.2.200 -> PASS.
	if r := evalV6([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "::ffff:192.0.2.0/120 5432/tcp", ToAddr: "::ffff:192.0.2.0/120", V6: true, Action: "DENY", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
		{RuleNumber: 2, To: "::ffff:192.0.2.200 5432/tcp", ToAddr: "::ffff:192.0.2.200", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	}); r.Status != shared.HealthStatusPass {
		t.Fatalf("ALLOW ::ffff:192.0.2.200 covered by DENY /120 must pass, got %+v", r)
	}
	// ALLOW ::ffff:127.0.0.1 (mapped loopback) on wildcard :: -> PASS.
	if r := evalV6([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "::ffff:127.0.0.1 5432/tcp", ToAddr: "::ffff:127.0.0.1", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	}); r.Status != shared.HealthStatusPass {
		t.Fatalf("ALLOW mapped loopback ::ffff:127.0.0.1 must pass, got %+v", r)
	}
	// ALLOW ::7f00:0 (not loopback!) on wildcard :: -> FAIL.
	if r := evalV6([]shared.HealthUFWRule{
		{RuleNumber: 1, To: "::7f00:0 5432/tcp", ToAddr: "::7f00:0", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
	}); r.Status != shared.HealthStatusFail {
		t.Fatalf("ALLOW non-loopback ::7f00:0 must fail, got %+v", r)
	}
	// Mapped prefix evaluated in IPv4 coordinate space (V6=false): ::ffff:192.0.2.0/120 shifts by -96 -> 192.0.2.0/24!
	if set, ok := ufwRuleDestIPSet(shared.HealthUFWRule{ToAddr: "::ffff:192.0.2.0/120"}, false); !ok || len(set) != 1 {
		t.Fatalf("expected mapped /120 in IPv4 space to yield 192.0.2.0/24, got ok=%v set=%+v", ok, set)
	} else {
		wantIV, _ := ipIntervalFromPrefix(netip.MustParsePrefix("192.0.2.0/24"))
		if set[0] != wantIV {
			t.Fatalf("mapped /120 in IPv4 space = %+v, want %+v", set[0], wantIV)
		}
	}

	// 4. Round-trip through JSON + sanitizeIncomingHealthFacts: single mapped IP and /128 agree,
	// legacy unmapped Agent upload (ToAddr="192.0.2.200", To="::ffff:192.0.2.200 ...", V6=true) is compatible,
	// mapped loopback stays excluded, and genuine address-family conflicts return unknown (never silently pass).
	evalSanitizedV6 := func(rule shared.HealthUFWRule) shared.HealthCheckResult {
		facts := shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				ListenersChecked:   true,
				Listeners:          []shared.IDSListenPort{{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres"}},
				UFWRules:           []shared.HealthUFWRule{rule},
			},
		}
		raw, _ := json.Marshal(facts)
		var decoded shared.HealthFacts
		_ = json.Unmarshal(raw, &decoded)
		sanitizeIncomingHealthFacts(&decoded)
		return evalNetRiskyService(decoded, healthEvalContext{})
	}
	for _, tc := range []struct {
		name string
		rule shared.HealthUFWRule
		want string
	}{
		{
			name: "new Agent single mapped IPv6",
			rule: shared.HealthUFWRule{RuleNumber: 1, To: "::ffff:192.0.2.200 5432/tcp (v6)", ToAddr: "::ffff:192.0.2.200", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			want: shared.HealthStatusFail,
		},
		{
			name: "new Agent /128 mapped IPv6",
			rule: shared.HealthUFWRule{RuleNumber: 1, To: "::ffff:192.0.2.200/128 5432/tcp (v6)", ToAddr: "::ffff:192.0.2.200/128", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			want: shared.HealthStatusFail,
		},
		{
			name: "legacy Agent unmapped IPv4-mapped IPv6",
			rule: shared.HealthUFWRule{RuleNumber: 1, To: "::ffff:192.0.2.200 5432/tcp (v6)", ToAddr: "192.0.2.200", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			want: shared.HealthStatusFail,
		},
		{
			name: "legacy Agent unmapped mapped loopback still excluded",
			rule: shared.HealthUFWRule{RuleNumber: 1, To: "::ffff:127.0.0.1 5432/tcp (v6)", ToAddr: "127.0.0.1", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			want: shared.HealthStatusPass,
		},
		{
			name: "genuine V6=true with plain IPv4 ToAddr conflicts -> unknown",
			rule: shared.HealthUFWRule{RuleNumber: 1, To: "192.0.2.200 5432/tcp (v6)", ToAddr: "192.0.2.200", V6: true, Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 5432, PortTo: 5432, Protos: []string{"tcp"}},
			want: shared.HealthStatusUnknown,
		},
	} {
		if got := evalSanitizedV6(tc.rule); got.Status != tc.want {
			t.Fatalf("%s: status=%q want=%q (%+v)", tc.name, got.Status, tc.want, got)
		}
	}
}
