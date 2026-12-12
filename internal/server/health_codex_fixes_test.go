package server

import (
	"encoding/json"
	"fmt"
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

	// 3. Even without reportVersion, explicit values ONLY accept what was listed (KeyB222); KeyEvil999 stays pending!
	if code, resp := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/baseline", map[string]any{
		"kind":   "ssh_key",
		"all":    true,
		"values": []string{"root:SHA256:KeyB222"},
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
	// list ALL ports and matching UFW rule numbers, NEVER emit bare "ufw deny <port>/tcp".
	multiHostFacts := shared.HealthFacts{
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{To: "3306/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 3306, PortTo: 3306, Protos: []string{"tcp"}},
				{To: "6379/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 6379, PortTo: 6379, Protos: []string{"tcp"}},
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
	if !strings.Contains(multiRes.Actual, "#1 3306/tcp ALLOW IN Anywhere") || !strings.Contains(multiRes.Actual, "#2 6379/tcp ALLOW IN Anywhere") {
		t.Fatalf("Actual must list all exposed ports and exact UFW rules: %q", multiRes.Actual)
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
		"checkId": "ssh.password_auth",
		"reason":  "legacy jumpbox",
		"days":    90,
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
		"checkId": "ssh.max_auth_tries",
		"reason":  "should block",
		"days":    7,
	}); code != 409 {
		t.Fatalf("expected 409 adding ignore on stale report, got %d", code)
	}
	if code, _ := healthAPICall(p, "DELETE", "/api/servers/"+id+"/health/ignores/ssh.password_auth", nil); code != 200 {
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
