package server

import (
	"strings"
	"testing"

	"mui/internal/shared"
)

func boolPtr(v bool) *bool { return &v }

func TestHealthRuleSSHEmptyPassword(t *testing.T) {
	// Pass
	passFacts := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{"permitemptypasswords": "no"}}}
	if r := evalSSHEmptyPassword(passFacts); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	// Fail (global)
	failFacts := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{"permitemptypasswords": "yes"}}}
	if r := evalSSHEmptyPassword(failFacts); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical || !r.SSHWarning {
		t.Fatalf("want critical fail with sshWarning, got %+v", r)
	}
	// Fail (root Match block override)
	rootFail := shared.HealthFacts{SSH: &shared.HealthSSHFacts{
		Global: map[string]string{"permitemptypasswords": "no"},
		Root:   map[string]string{"permitemptypasswords": "yes"},
	}}
	if r := evalSSHEmptyPassword(rootFail); r.Status != shared.HealthStatusFail {
		t.Fatalf("want fail on root match override, got %+v", r)
	}
	// Unknown
	unkFacts := shared.HealthFacts{Errors: map[string]string{"ssh": "timeout"}}
	if r := evalSSHEmptyPassword(unkFacts); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleSSHRootPassword(t *testing.T) {
	// Pass (prohibit-password)
	pass1 := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Root: map[string]string{
		"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "kbdinteractiveauthentication": "no",
	}}}
	if r := evalSSHRootPassword(pass1); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass for prohibit-password, got %+v", r)
	}
	// Pass (permitrootlogin yes, but password + kbd both no)
	pass2 := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Root: map[string]string{
		"permitrootlogin": "yes", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
	}}}
	if r := evalSSHRootPassword(pass2); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass when both auth methods disabled, got %+v", r)
	}
	// Fail (Match block enables root password even if global disabled)
	fail1 := shared.HealthFacts{SSH: &shared.HealthSSHFacts{
		Global: map[string]string{"permitrootlogin": "no", "passwordauthentication": "no"},
		Root:   map[string]string{"permitrootlogin": "yes", "passwordauthentication": "yes", "kbdinteractiveauthentication": "no"},
	}}
	if r := evalSSHRootPassword(fail1); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
		t.Fatalf("want high fail, got %+v", r)
	}
	// Fail (keyboard-interactive enabled)
	fail2 := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Root: map[string]string{
		"permitrootlogin": "yes", "passwordauthentication": "no", "kbdinteractiveauthentication": "yes",
	}}}
	if r := evalSSHRootPassword(fail2); r.Status != shared.HealthStatusFail {
		t.Fatalf("want fail for kbdinteractive, got %+v", r)
	}
	// Unknown (ssh_root error)
	unk := shared.HealthFacts{Errors: map[string]string{"ssh_root": "failed"}}
	if r := evalSSHRootPassword(unk); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleSSHPasswordAuth(t *testing.T) {
	// Pass
	pass := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{
		"passwordauthentication": "no", "kbdinteractiveauthentication": "no",
	}}}
	if r := evalSSHPasswordAuth(pass, healthEvalContext{}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	// Fail medium (below IDS threshold)
	fail := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{
		"passwordauthentication": "yes", "kbdinteractiveauthentication": "no",
	}}}
	if r := evalSSHPasswordAuth(fail, healthEvalContext{SSHFails24h: 4, SSHBruteThreshold: 10}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
		t.Fatalf("want medium fail below threshold, got %+v", r)
	}
	// Fail high (escalated by IDS 24h failures >= threshold)
	if r := evalSSHPasswordAuth(fail, healthEvalContext{SSHFails24h: 12, SSHUniqueIPs24h: 3, SSHBruteThreshold: 10}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
		t.Fatalf("want high fail on brute force escalation, got %+v", r)
	}
	// Unknown
	if r := evalSSHPasswordAuth(shared.HealthFacts{Errors: map[string]string{"ssh": "err"}}, healthEvalContext{}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleSSHWeakCrypto(t *testing.T) {
	// Pass
	pass := shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{
		"ciphers":       "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
		"macs":          "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
	}}}
	if r := evalSSHWeakCrypto(pass); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	// Fail (each weak family)
	for _, weak := range []map[string]string{
		{"ciphers": "aes128-cbc,aes256-ctr"},
		{"ciphers": "arcfour256"},
		{"kexalgorithms": "curve25519-sha256,diffie-hellman-group1-sha1"},
		{"kexalgorithms": "diffie-hellman-group14-sha1"},
		{"macs": "hmac-md5,hmac-sha2-256"},
		{"macs": "hmac-sha1-etm@openssh.com"},
	} {
		r := evalSSHWeakCrypto(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: weak}})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
			t.Fatalf("weak=%v: want low fail, got %+v", weak, r)
		}
	}
	// Unknown
	if r := evalSSHWeakCrypto(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{}}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown when no crypto keys present, got %+v", r)
	}
}

func TestHealthRuleSSHMaxAuthTries(t *testing.T) {
	if r := evalSSHMaxAuthTries(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{"maxauthtries": "6"}}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass at 6, got %+v", r)
	}
	if r := evalSSHMaxAuthTries(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{"maxauthtries": "7"}}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
		t.Fatalf("want low fail at 7, got %+v", r)
	}
	if r := evalSSHMaxAuthTries(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Global: map[string]string{"maxauthtries": "abc"}}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown on bad int, got %+v", r)
	}
}

func TestHealthRuleAcctUID0(t *testing.T) {
	pass := shared.HealthFacts{Accounts: &shared.HealthAccountFacts{
		PasswdRead: true,
		Users:      []shared.HealthPasswdUser{{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true}},
	}}
	if r := evalAcctUID0(pass); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	// Extra UID 0 and forged root name (IsRoot=false)
	fail := shared.HealthFacts{Accounts: &shared.HealthAccountFacts{
		PasswdRead: true,
		Users: []shared.HealthPasswdUser{
			{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true},
			{Name: "toor", UID: 0, Shell: "/bin/sh", IsRoot: false},
			{Name: "root", UID: 0, Shell: "/bin/sh", IsRoot: false},
		},
	}}
	if r := evalAcctUID0(fail); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical {
		t.Fatalf("want critical fail, got %+v", r)
	}
	if r := evalAcctUID0(shared.HealthFacts{Errors: map[string]string{"passwd": "permission denied"}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleAcctEmptyPassword(t *testing.T) {
	if r := evalAcctEmptyPassword(shared.HealthFacts{Accounts: &shared.HealthAccountFacts{ShadowRead: true}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	if r := evalAcctEmptyPassword(shared.HealthFacts{Accounts: &shared.HealthAccountFacts{ShadowRead: true, EmptyPasswordUsers: []string{"guest"}}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical {
		t.Fatalf("want critical fail, got %+v", r)
	}
	if r := evalAcctEmptyPassword(shared.HealthFacts{Errors: map[string]string{"shadow": "err"}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleAcctNewLoginUser(t *testing.T) {
	facts := shared.HealthFacts{Accounts: &shared.HealthAccountFacts{
		PasswdRead: true,
		Users: []shared.HealthPasswdUser{
			{Name: "root", UID: 0, Shell: "/bin/bash", IsRoot: true},
			{Name: "daemon", UID: 1, Shell: "/usr/sbin/nologin"},
			{Name: "ops", UID: 1000, Shell: "/bin/sh"},
		},
	}}
	// First scan establishes baseline -> pass
	r1, users1 := evalAcctNewLoginUser(facts, healthEvalContext{BaselineInitialized: false})
	if r1.Status != shared.HealthStatusPass || len(users1) != 2 {
		t.Fatalf("first scan want pass with 2 login users, got %+v users=%v", r1, users1)
	}
	// Subsequent scan matching baseline -> pass
	r2, _ := evalAcctNewLoginUser(facts, healthEvalContext{
		BaselineInitialized: true,
		LoginUserBaseline:   map[string]bool{"root": true, "ops": true},
	})
	if r2.Status != shared.HealthStatusPass {
		t.Fatalf("matching baseline want pass, got %+v", r2)
	}
	// Subsequent scan with new user -> fail (medium)
	r3, _ := evalAcctNewLoginUser(facts, healthEvalContext{
		BaselineInitialized: true,
		LoginUserBaseline:   map[string]bool{"root": true},
	})
	if r3.Status != shared.HealthStatusFail || r3.Severity != shared.HealthSeverityMedium {
		t.Fatalf("new user want medium fail, got %+v", r3)
	}
	// Unknown
	r4, _ := evalAcctNewLoginUser(shared.HealthFacts{Errors: map[string]string{"passwd": "err"}}, healthEvalContext{})
	if r4.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r4)
	}
}

func TestHealthRuleAcctSudoNoPasswd(t *testing.T) {
	if r := evalAcctSudoNoPasswd(shared.HealthFacts{Accounts: &shared.HealthAccountFacts{SudoersChecked: true, SudoersInstalled: true}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	if r := evalAcctSudoNoPasswd(shared.HealthFacts{Accounts: &shared.HealthAccountFacts{SudoersChecked: true, SudoersInstalled: false}}); r.Status != shared.HealthStatusNA {
		t.Fatalf("want na when sudo not installed, got %+v", r)
	}
	if r := evalAcctSudoNoPasswd(shared.HealthFacts{Accounts: &shared.HealthAccountFacts{
		SudoersChecked: true, SudoersInstalled: true,
		SudoNoPasswd: []shared.HealthSudoRule{{File: "/etc/sudoers.d/ops", Line: "ops ALL=(ALL) NOPASSWD: ALL"}},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityInfo {
		t.Fatalf("want info fail, got %+v", r)
	}
	if r := evalAcctSudoNoPasswd(shared.HealthFacts{Errors: map[string]string{"sudoers": "err"}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleNetFirewall(t *testing.T) {
	ufwSrv := healthEvalContext{Server: shared.Server{FirewallMode: "ufw"}}
	manualSrv := healthEvalContext{Server: shared.Server{FirewallMode: "manual"}}

	if r := evalNetFirewall(shared.HealthFacts{}, manualSrv); r.Status != shared.HealthStatusNA {
		t.Fatalf("manual firewall want na, got %+v", r)
	}
	pass := shared.HealthFacts{Exposure: &shared.HealthExposureFacts{UFWInstalled: true, UFWStatus: "active", UFWDefaultIncoming: "deny"}}
	if r := evalNetFirewall(pass, ufwSrv); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	for _, f := range []shared.HealthFacts{
		{Exposure: &shared.HealthExposureFacts{UFWInstalled: false, UFWStatus: "unavailable"}},
		{Exposure: &shared.HealthExposureFacts{UFWInstalled: true, UFWStatus: "inactive"}},
		{Exposure: &shared.HealthExposureFacts{UFWInstalled: true, UFWStatus: "active", UFWDefaultIncoming: "allow"}},
		{Exposure: &shared.HealthExposureFacts{UFWInstalled: true, UFWStatus: "active", UFWDefaultIncoming: "reject"}},
	} {
		if r := evalNetFirewall(f, ufwSrv); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
			t.Fatalf("facts=%+v want high fail, got %+v", f.Exposure, r)
		}
	}
	if r := evalNetFirewall(shared.HealthFacts{Errors: map[string]string{"ufw": "timeout"}}, ufwSrv); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleNetRiskyService(t *testing.T) {
	ufwSrv := healthEvalContext{Server: shared.Server{FirewallMode: "ufw"}}
	manualSrv := healthEvalContext{Server: shared.Server{FirewallMode: "manual"}}

	// Pass: no risky listeners
	if r := evalNetRiskyService(shared.HealthFacts{Exposure: &shared.HealthExposureFacts{
		ListenersChecked: true,
		Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "sing-box"}},
	}}, ufwSrv); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass when no risky ports, got %+v", r)
	}

	// Pass: MySQL listening on 0.0.0.0, but UFW active default deny and only allows 10.0.0.0/8
	if r := evalNetRiskyService(shared.HealthFacts{Exposure: &shared.HealthExposureFacts{
		UFWInstalled:       true,
		UFWStatus:          "active",
		UFWDefaultIncoming: "deny",
		UFWRules: []shared.HealthUFWRule{
			{To: "3306/tcp", Action: "ALLOW", Direction: "IN", From: "10.0.0.0/8", PortFrom: 3306, PortTo: 3306, Protos: []string{"tcp"}},
		},
		ListenersChecked: true,
		Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "mysqld"}},
	}}, ufwSrv); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass when UFW restricts to private CIDR, got %+v", r)
	}

	// Fail high: Redis exposed via ALLOW IN Anywhere
	if r := evalNetRiskyService(shared.HealthFacts{Exposure: &shared.HealthExposureFacts{
		UFWInstalled:       true,
		UFWStatus:          "active",
		UFWDefaultIncoming: "deny",
		UFWRules: []shared.HealthUFWRule{
			{To: "6379/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 6379, PortTo: 6379, Protos: []string{"tcp"}},
		},
		ListenersChecked: true,
		Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"}},
	}}, ufwSrv); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
		t.Fatalf("want high fail for exposed Redis, got %+v", r)
	}

	// Fail critical: Docker API 2375 exposed when UFW inactive on UFW-managed server
	if r := evalNetRiskyService(shared.HealthFacts{Exposure: &shared.HealthExposureFacts{
		UFWInstalled:     true,
		UFWStatus:        "inactive",
		ListenersChecked: true,
		Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 2375, Process: "dockerd"}},
	}}, ufwSrv); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical {
		t.Fatalf("want critical fail for Docker API 2375, got %+v", r)
	}

	// Unknown: listeners error
	if r := evalNetRiskyService(shared.HealthFacts{Errors: map[string]string{"listeners": "ss failed"}}, ufwSrv); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown on listeners error, got %+v", r)
	}
	// Unknown: manual firewall + UFW inactive + risky listener
	if r := evalNetRiskyService(shared.HealthFacts{Exposure: &shared.HealthExposureFacts{
		UFWInstalled:     false,
		UFWStatus:        "unavailable",
		ListenersChecked: true,
		Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"}},
	}}, manualSrv); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown on manual firewall with risky port, got %+v", r)
	}
}

func TestHealthRuleSysTimeSync(t *testing.T) {
	if r := evalSysTimeSync(shared.HealthFacts{System: &shared.HealthSystemFacts{TimeSynchronized: boolPtr(true), TimeDetail: "yes"}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass, got %+v", r)
	}
	if r := evalSysTimeSync(shared.HealthFacts{System: &shared.HealthSystemFacts{TimeSynchronized: boolPtr(false), TimeDetail: "no"}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
		t.Fatalf("want low fail, got %+v", r)
	}
	if r := evalSysTimeSync(shared.HealthFacts{Errors: map[string]string{"time_sync": "dbus err"}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown, got %+v", r)
	}
}

func TestHealthRuleSysAgentVersion(t *testing.T) {
	if r := evalSysAgentVersion(healthEvalContext{AgentVersion: "0.6.37", PanelReleaseVersion: ""}); r.Status != shared.HealthStatusNA {
		t.Fatalf("want na when panel release empty, got %+v", r)
	}
	if r := evalSysAgentVersion(healthEvalContext{AgentVersion: "0.6.37", PanelReleaseVersion: "0.6.38"}); r.Status != shared.HealthStatusPass {
		t.Fatalf("want pass when 1 patch behind, got %+v", r)
	}
	if r := evalSysAgentVersion(healthEvalContext{AgentVersion: "0.6.37", PanelReleaseVersion: "0.6.39"}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow || !r.CanUpgrade {
		t.Fatalf("want low fail with CanUpgrade when 2 patches behind, got %+v", r)
	}
	if r := evalSysAgentVersion(healthEvalContext{AgentVersion: "bad", PanelReleaseVersion: "0.6.39"}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("want unknown on bad semver, got %+v", r)
	}
}

func TestComputeHealthGrade(t *testing.T) {
	// Low and info failures still yield good.
	grade, counts, _ := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "a", Status: shared.HealthStatusPass},
		{ID: "b", Status: shared.HealthStatusFail, Severity: shared.HealthSeverityLow},
		{ID: "c", Status: shared.HealthStatusFail, Severity: shared.HealthSeverityInfo},
	})
	if grade != shared.HealthGradeGood || counts.Low != 1 || counts.Info != 1 {
		t.Fatalf("low+info should stay good, got grade=%q counts=%+v", grade, counts)
	}

	// More than 1/3 unknown turns good into incomplete (2/5 > 1/3).
	grade, _, reason := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "1", Status: shared.HealthStatusPass},
		{ID: "2", Status: shared.HealthStatusPass},
		{ID: "3", Status: shared.HealthStatusPass},
		{ID: "4", Status: shared.HealthStatusUnknown},
		{ID: "5", Status: shared.HealthStatusUnknown},
	})
	if grade != shared.HealthGradeIncomplete || reason == "" {
		t.Fatalf("2/5 unknown should be incomplete, got grade=%q reason=%q", grade, reason)
	}

	// Exactly 1/3 unknown stays good (1/3 is not > 1/3).
	grade, _, _ = computeHealthGrade([]shared.HealthCheckResult{
		{ID: "1", Status: shared.HealthStatusPass},
		{ID: "2", Status: shared.HealthStatusPass},
		{ID: "3", Status: shared.HealthStatusUnknown},
	})
	if grade != shared.HealthGradeGood {
		t.Fatalf("1/3 unknown should stay good, got %q", grade)
	}

	// High failure takes precedence even when > 1/3 are unknown.
	grade, _, _ = computeHealthGrade([]shared.HealthCheckResult{
		{ID: "1", Status: shared.HealthStatusFail, Severity: shared.HealthSeverityHigh},
		{ID: "2", Status: shared.HealthStatusUnknown},
		{ID: "3", Status: shared.HealthStatusUnknown},
	})
	if grade != shared.HealthGradeHigh {
		t.Fatalf("high failure must override incomplete, got %q", grade)
	}
}

func TestSSHRemediationCommandsUse00DropInAppendAndVerify(t *testing.T) {
	failFacts := shared.HealthFacts{
		SSH: &shared.HealthSSHFacts{
			Installed: true,
			Global: map[string]string{
				"permitemptypasswords":         "yes",
				"passwordauthentication":       "yes",
				"kbdinteractiveauthentication": "yes",
				"ciphers":                      "aes128-cbc",
				"kexalgorithms":                "diffie-hellman-group1-sha1",
				"macs":                         "hmac-sha1",
				"maxauthtries":                 "10",
			},
			Root: map[string]string{
				"permitemptypasswords":         "yes",
				"permitrootlogin":              "yes",
				"passwordauthentication":       "yes",
				"kbdinteractiveauthentication": "no",
			},
		},
	}

	checks := []shared.HealthCheckResult{
		evalSSHEmptyPassword(failFacts),
		evalSSHRootPassword(failFacts),
		evalSSHPasswordAuth(failFacts, healthEvalContext{}),
		evalSSHWeakCrypto(failFacts),
		evalSSHMaxAuthTries(failFacts),
	}

	for _, c := range checks {
		t.Run(c.ID, func(t *testing.T) {
			if c.Status != shared.HealthStatusFail {
				t.Fatalf("expected fail status, got %q", c.Status)
			}
			if !c.SSHWarning {
				t.Fatalf("expected SSHWarning=true")
			}
			if c.Remediation == nil {
				t.Fatalf("expected remediation commands")
			}
			deb := c.Remediation.Debian
			alp := c.Remediation.Alpine

			// Both must write to 00-mui-hardening.conf (never 99-).
			for name, cmd := range map[string]string{"Debian": deb, "Alpine": alp} {
				if !strings.Contains(cmd, sshHardeningDropInPath) {
					t.Fatalf("%s command missing %s: %s", name, sshHardeningDropInPath, cmd)
				}
				if strings.Contains(cmd, "99-mui-hardening.conf") {
					t.Fatalf("%s command still references 99-mui-hardening.conf: %s", name, cmd)
				}
			}

			// Append-only checks.
			if !strings.Contains(deb, "sudo tee -a "+sshHardeningDropInPath) {
				t.Fatalf("Debian command must append with sudo tee -a: %s", deb)
			}
			if strings.Contains(deb, "sudo tee "+sshHardeningDropInPath) {
				t.Fatalf("Debian command must not overwrite with tee: %s", deb)
			}
			if !strings.Contains(alp, ">> "+sshHardeningDropInPath) {
				t.Fatalf("Alpine command must append with >>: %s", alp)
			}
			if strings.Contains(alp, " > "+sshHardeningDropInPath) {
				t.Fatalf("Alpine command must not overwrite with >: %s", alp)
			}
			if strings.Contains(alp, "sudo ") {
				t.Fatalf("Alpine command should not use sudo: %s", alp)
			}

			// Post-reload verification step checks.
			debReload := strings.Index(deb, "systemctl reload ssh")
			debVerify := strings.Index(deb, "sudo sshd -T")
			debGrep := strings.Index(deb, "| grep -iE '")
			if debReload < 0 || debVerify < debReload || debGrep < debVerify {
				t.Fatalf("Debian command missing post-reload sshd -T verification: %s", deb)
			}
			alpReload := strings.Index(alp, "rc-service sshd reload")
			alpVerify := strings.Index(alp, "sshd -T")
			alpGrep := strings.Index(alp, "| grep -iE '")
			if alpReload < 0 || alpVerify < alpReload || alpGrep < alpVerify {
				t.Fatalf("Alpine command missing post-reload sshd -T verification: %s", alp)
			}
		})
	}
}

func TestSSHNotStartedPrivilegeSeparationHint(t *testing.T) {
	// Constructed from OpenSSH sshd.c:
	//   fatal("Missing privilege separation directory: %s", _PATH_PRIVSEP_CHROOT_DIR);
	// on Debian/Ubuntu (_PATH_PRIVSEP_CHROOT_DIR = "/run/sshd"), wrapped by Agent's
	// runFixedCommand ("<cmd>: exit status 255: <stderr>").
	const openSSHPrivsepErr = "sshd: exit status 255: Missing privilege separation directory: /run/sshd"
	const openSSHPrivsepErrUpper = "sshd: exit status 255: MISSING PRIVILEGE SEPARATION DIRECTORY: /run/sshd"
	const wantSummary = "SSH 服务尚未启动，暂时无法读取生效配置"
	const wantHint = "系统使用按需启动的 SSH（如 Ubuntu 24.04 的 ssh.socket），开机后尚未有 SSH 连接时 sshd 还没运行。建立一次 SSH 连接后再点「立即体检」即可。"

	baseHealthyFacts := func() shared.HealthFacts {
		return shared.HealthFacts{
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
	baseCtx := healthEvalContext{
		Server:              shared.Server{FirewallMode: "ufw"},
		AgentVersion:        "0.6.37",
		PanelReleaseVersion: "0.6.37",
	}
	sshIDs := []string{
		"ssh.empty_password",
		"ssh.root_password",
		"ssh.password_auth",
		"ssh.weak_crypto",
		"ssh.max_auth_tries",
	}

	for _, tc := range []struct {
		name   string
		errMsg string
	}{
		{name: "standard case", errMsg: openSSHPrivsepErr},
		{name: "case insensitive", errMsg: openSSHPrivsepErrUpper},
	} {
		t.Run("ssh error "+tc.name, func(t *testing.T) {
			facts := baseHealthyFacts()
			facts.Errors = map[string]string{"ssh": tc.errMsg}
			if !isSSHServiceNotStarted(facts) {
				t.Fatalf("expected isSSHServiceNotStarted=true for %q", tc.errMsg)
			}

			results, _, _ := evaluateHealthChecks(facts, baseCtx)
			byID := make(map[string]shared.HealthCheckResult, len(results))
			for _, r := range results {
				byID[r.ID] = r
			}
			for _, id := range sshIDs {
				c, ok := byID[id]
				if !ok {
					t.Fatalf("missing check %s", id)
				}
				if c.Status != shared.HealthStatusUnknown {
					t.Fatalf("%s: want status=unknown, got %q", id, c.Status)
				}
				if c.Summary != wantSummary {
					t.Fatalf("%s: summary=%q, want %q", id, c.Summary, wantSummary)
				}
				if c.Actual != tc.errMsg {
					t.Fatalf("%s: actual=%q, want %q", id, c.Actual, tc.errMsg)
				}
				if c.Risk != wantHint {
					t.Fatalf("%s: risk=%q, want %q", id, c.Risk, wantHint)
				}
				if c.Remediation != nil {
					t.Fatalf("%s: expected nil remediation, got %+v", id, c.Remediation)
				}
				if c.SSHWarning {
					t.Fatalf("%s: expected SSHWarning=false", id)
				}
			}

			grade, counts, reason := computeHealthGrade(results)
			if grade != shared.HealthGradeIncomplete {
				t.Fatalf("want grade=incomplete, got %q (counts=%+v)", grade, counts)
			}
			if counts.Unknown != 5 {
				t.Fatalf("want 5 unknown checks, got %+v", counts)
			}
			if reason != "SSH 服务尚未启动" {
				t.Fatalf("incompleteReason=%q, want %q", reason, "SSH 服务尚未启动")
			}
		})
	}

	t.Run("only ssh_root error affects ssh.root_password only", func(t *testing.T) {
		facts := baseHealthyFacts()
		facts.SSH = &shared.HealthSSHFacts{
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
		}
		facts.Errors = map[string]string{"ssh_root": openSSHPrivsepErr}
		if !isSSHServiceNotStarted(facts) {
			t.Fatalf("expected isSSHServiceNotStarted=true when ssh_root fails with privsep error")
		}

		results, _, _ := evaluateHealthChecks(facts, baseCtx)
		byID := make(map[string]shared.HealthCheckResult, len(results))
		for _, r := range results {
			byID[r.ID] = r
		}

		rootCheck := byID["ssh.root_password"]
		if rootCheck.Status != shared.HealthStatusUnknown ||
			rootCheck.Summary != wantSummary ||
			rootCheck.Actual != openSSHPrivsepErr ||
			rootCheck.Risk != wantHint ||
			rootCheck.Remediation != nil ||
			rootCheck.SSHWarning {
			t.Fatalf("unexpected ssh.root_password result: %+v", rootCheck)
		}

		for _, id := range []string{"ssh.empty_password", "ssh.password_auth", "ssh.weak_crypto", "ssh.max_auth_tries"} {
			if byID[id].Status != shared.HealthStatusPass {
				t.Fatalf("%s should remain pass when only ssh_root errored, got %+v", id, byID[id])
			}
		}

		grade, _, reason := computeHealthGrade(results)
		if grade != shared.HealthGradeIncomplete || reason != sshNotStartedReason {
			t.Fatalf("unknown critical check ssh.root_password should degrade grade to incomplete (%q), got grade=%q reason=%q", sshNotStartedReason, grade, reason)
		}
	})

	t.Run("other ssh errors keep existing behavior", func(t *testing.T) {
		const timeoutErr = "sshd 超时（20s）"
		facts := baseHealthyFacts()
		facts.Errors = map[string]string{"ssh": timeoutErr}
		if isSSHServiceNotStarted(facts) {
			t.Fatalf("expected isSSHServiceNotStarted=false for timeout")
		}

		results, _, _ := evaluateHealthChecks(facts, baseCtx)
		byID := make(map[string]shared.HealthCheckResult, len(results))
		for _, r := range results {
			byID[r.ID] = r
		}
		for _, id := range sshIDs {
			c := byID[id]
			if c.Status != shared.HealthStatusUnknown {
				t.Fatalf("%s: want unknown, got %q", id, c.Status)
			}
			if c.Summary != "无法读取 SSH 生效配置" {
				t.Fatalf("%s: summary=%q, want existing default", id, c.Summary)
			}
			if c.Actual != timeoutErr {
				t.Fatalf("%s: actual=%q, want %q", id, c.Actual, timeoutErr)
			}
			if c.Risk != "" {
				t.Fatalf("%s: expected empty risk on timeout, got %q", id, c.Risk)
			}
		}

		grade, _, reason := computeHealthGrade(results)
		if grade != shared.HealthGradeIncomplete {
			t.Fatalf("want grade=incomplete, got %q", grade)
		}
		if reason == "SSH 服务尚未启动" || !strings.Contains(reason, "超过三分之一") {
			t.Fatalf("timeout incompleteReason should keep generic text, got %q", reason)
		}

		// Also verify ssh_root non-privsep error keeps original summary.
		rootTimeout := evalSSHRootPassword(shared.HealthFacts{Errors: map[string]string{"ssh_root": timeoutErr}})
		if rootTimeout.Status != shared.HealthStatusUnknown ||
			rootTimeout.Summary != "无法读取 root 生效的 SSH 配置（Match 块）" ||
			rootTimeout.Actual != timeoutErr ||
			rootTimeout.Risk != "" {
			t.Fatalf("unexpected ssh_root timeout result: %+v", rootTimeout)
		}
	})

	t.Run("high severity failure still overrides incomplete", func(t *testing.T) {
		facts := baseHealthyFacts()
		facts.Errors = map[string]string{"ssh": openSSHPrivsepErr}
		facts.Exposure.UFWStatus = "inactive"
		results, _, _ := evaluateHealthChecks(facts, baseCtx)
		grade, _, reason := computeHealthGrade(results)
		if grade != shared.HealthGradeHigh || reason != "" {
			t.Fatalf("high failure must override incomplete, got grade=%q reason=%q", grade, reason)
		}
	})
}


