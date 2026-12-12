package server

import (
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestHealthRulePatchSecurity(t *testing.T) {
	// NA: old Agent without Patches field.
	na := evalPatchSecurity(shared.HealthFacts{})
	if na.Status != shared.HealthStatusNA || !strings.Contains(na.Summary, "需要升级 Agent") {
		t.Fatalf("old agent should be NA, got %+v", na)
	}

	// Unknown: dpkg/apk locked.
	locked := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches:  &shared.HealthPatchFacts{PackageManager: "apt", Locked: true, LockDetail: "/var/lib/dpkg/lock-frontend"},
	})
	if locked.Status != shared.HealthStatusUnknown || locked.Summary != "系统正在安装更新" {
		t.Fatalf("locked should be unknown '系统正在安装更新', got %+v", locked)
	}

	// Unknown: simulation error.
	simErr := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches:  &shared.HealthPatchFacts{PackageManager: "apt"},
		Errors:   map[string]string{"patch_sim": "apt-get timeout"},
	})
	if simErr.Status != shared.HealthStatusUnknown {
		t.Fatalf("sim err should be unknown, got %+v", simErr)
	}

	// Pass: 0 security updates (non-security updates do not fail on Debian/Ubuntu).
	pass := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    2,
			SecurityUpdates: 0,
			Updates: []shared.HealthPackageUpdate{
				{Name: "ca-certificates", Current: "20240203", Candidate: "20240203ubuntu0.24.04.1", Security: false},
			},
		},
	})
	if pass.Status != shared.HealthStatusPass {
		t.Fatalf("0 security updates should pass, got %+v", pass)
	}

	// Fail medium: security updates without critical packages.
	med := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    2,
			SecurityUpdates: 2,
			Updates: []shared.HealthPackageUpdate{
				{Name: "tzdata", Current: "2026c", Candidate: "2026f", Security: true},
				{Name: "zlib1g", Current: "1.2", Candidate: "1.3", Security: true},
			},
		},
	})
	if med.Status != shared.HealthStatusFail || med.Severity != shared.HealthSeverityMedium || len(med.Packages) != 2 {
		t.Fatalf("non-critical security updates should fail medium, got %+v", med)
	}

	// Fail high: critical package present -> sorted first and marked Critical.
	high := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    3,
			SecurityUpdates: 3,
			Updates: []shared.HealthPackageUpdate{
				{Name: "zlib1g", Current: "1.0", Candidate: "1.1", Security: true},
				{Name: "libssl3t64", Current: "3.0.13-1", Candidate: "3.0.13-2", Security: true},
				{Name: "openssh-server", Current: "1:9.6p1-1", Candidate: "1:9.6p1-2", Security: true},
			},
		},
	})
	if high.Status != shared.HealthStatusFail || high.Severity != shared.HealthSeverityHigh {
		t.Fatalf("critical security updates should fail high, got %+v", high)
	}
	if len(high.Packages) != 3 || !high.Packages[0].Critical || !high.Packages[1].Critical || high.Packages[2].Critical {
		t.Fatalf("critical packages should sort first: %+v", high.Packages)
	}
	if high.Remediation == nil || !strings.Contains(high.Remediation.Debian, "--only-upgrade") {
		t.Fatalf("expected --only-upgrade remediation: %+v", high.Remediation)
	}

	// Alpine: all upgradable packages count as security updates; musl escalates to high.
	alp := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "alpine",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apk",
			Simulated:       true,
			TotalUpdates:    2,
			SecurityUpdates: 2,
			Updates: []shared.HealthPackageUpdate{
				{Name: "zlib", Current: "1.3.2-r1", Candidate: "1.4-r0", Security: true},
				{Name: "musl", Current: "1.2.5-r24", Candidate: "1.2.6-r3", Security: true},
			},
		},
	})
	if alp.Status != shared.HealthStatusFail || alp.Severity != shared.HealthSeverityHigh || !alp.Packages[0].Critical || alp.Packages[0].Name != "musl" {
		t.Fatalf("alpine musl should fail high and sort first: %+v", alp)
	}
}

func TestHealthRulePatchReboot(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	ctx := healthEvalContext{Now: now}

	// NA: old Agent.
	if r := evalPatchReboot(shared.HealthFacts{}, ctx); r.Status != shared.HealthStatusNA {
		t.Fatalf("old agent should be NA, got %+v", r)
	}

	// Unknown: not checked.
	if r := evalPatchReboot(shared.HealthFacts{Patches: &shared.HealthPatchFacts{}}, ctx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("unchecked reboot should be unknown, got %+v", r)
	}

	// Pass: Ubuntu matching kernel and no reboot-required file.
	if r := evalPatchReboot(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:        "apt",
			RebootChecked:         true,
			RunningKernel:         "6.8.0-51-generic",
			LatestInstalledKernel: "6.8.0-51-generic",
		},
	}, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("matching kernel should pass, got %+v", r)
	}

	// Pass: Alpine matching running 6.6.58-0-virt vs installed 6.6.58-r0.
	if r := evalPatchReboot(shared.HealthFacts{
		OSFamily: "alpine",
		Patches: &shared.HealthPatchFacts{
			PackageManager:        "apk",
			RebootChecked:         true,
			RunningKernel:         "6.6.58-0-virt",
			LatestInstalledKernel: "6.6.58-r0",
		},
	}, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("alpine matching kernel should pass, got %+v", r)
	}

	// Fail medium: reboot-required file 5 days old.
	t5 := now.Add(-5 * 24 * time.Hour)
	med := evalPatchReboot(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:     "apt",
			RebootChecked:      true,
			RebootRequiredFile: true,
			RebootRequiredAt:   &t5,
			RebootRequiredPkgs: []string{"linux-image-6.8.0-51-generic"},
		},
	}, ctx)
	if med.Status != shared.HealthStatusFail || med.Severity != shared.HealthSeverityMedium || med.RebootDays == nil || *med.RebootDays != 5 {
		t.Fatalf("5d reboot pending should fail medium with 5 days, got %+v", med)
	}

	// Fail high: Alpine kernel outdated for 19 days (> 14 days).
	t19 := now.Add(-19 * 24 * time.Hour)
	high := evalPatchReboot(shared.HealthFacts{
		OSFamily: "alpine",
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apk",
			RebootChecked:           true,
			RunningKernel:           "6.6.58-0-virt",
			LatestInstalledKernel:   "6.6.63-r0",
			LatestKernelInstalledAt: &t19,
		},
	}, ctx)
	if high.Status != shared.HealthStatusFail || high.Severity != shared.HealthSeverityHigh || high.RebootDays == nil || *high.RebootDays != 19 {
		t.Fatalf("19d alpine kernel pending should fail high, got %+v", high)
	}
}

func TestHealthRulePatchEOL(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	ctx := healthEvalContext{Now: now}
	hasPatches := &shared.HealthPatchFacts{PackageManager: "apt"}

	// NA: old Agent.
	if r := evalPatchEOL(shared.HealthFacts{OSID: "ubuntu", OSVersion: "24.04"}, ctx); r.Status != shared.HealthStatusNA {
		t.Fatalf("old agent should be NA for patch.eol, got %+v", r)
	}

	// Unknown: unlisted OS version.
	unk := evalPatchEOL(shared.HealthFacts{OSID: "rocky", OSVersion: "9.4", Patches: hasPatches}, ctx)
	if unk.Status != shared.HealthStatusUnknown || !strings.Contains(unk.Summary, "未收录该系统版本") {
		t.Fatalf("unlisted OS should be unknown, got %+v", unk)
	}

	// Pass: Ubuntu 24.04.5 (EOL 2029-05-31).
	pass := evalPatchEOL(shared.HealthFacts{OSID: "ubuntu", OSVersion: "24.04.5", Patches: hasPatches}, ctx)
	if pass.Status != shared.HealthStatusPass {
		t.Fatalf("ubuntu 24.04 should pass on 2026-12-06, got %+v", pass)
	}

	// Fail high: Debian 11 (EOL 2026-08-31) and Alpine 3.21 (EOL 2026-11-01).
	for _, tc := range []struct{ id, ver string }{
		{"debian", "11"},
		{"alpine", "3.19.9"},
		{"alpine", "3.20.10"},
		{"alpine", "3.21.10"},
	} {
		r := evalPatchEOL(shared.HealthFacts{OSID: tc.id, OSVersion: tc.ver, Patches: hasPatches}, ctx)
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
			t.Fatalf("%s %s should fail high as expired, got %+v", tc.id, tc.ver, r)
		}
	}

	// Fail low: < 90 days before Alpine 3.22 EOL (2027-05-01 -> test on 2027-03-01 = 61 days left).
	nearCtx := healthEvalContext{Now: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
	near := evalPatchEOL(shared.HealthFacts{OSID: "alpine", OSVersion: "3.22.8", Patches: &shared.HealthPatchFacts{PackageManager: "apk"}}, nearCtx)
	if near.Status != shared.HealthStatusFail || near.Severity != shared.HealthSeverityLow {
		t.Fatalf("alpine 3.22 with 61d left should fail low, got %+v", near)
	}
}

func TestHealthRulePatchAuto(t *testing.T) {
	// NA: old Agent.
	if r := evalPatchAuto(shared.HealthFacts{}); r.Status != shared.HealthStatusNA {
		t.Fatalf("old agent should be NA, got %+v", r)
	}
	// NA: Alpine.
	if r := evalPatchAuto(shared.HealthFacts{OSFamily: "alpine", Patches: &shared.HealthPatchFacts{PackageManager: "apk"}}); r.Status != shared.HealthStatusNA {
		t.Fatalf("alpine should be NA, got %+v", r)
	}
	// Unknown: error.
	if r := evalPatchAuto(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches:  &shared.HealthPatchFacts{PackageManager: "apt"},
		Errors:   map[string]string{"patch_auto": "apt-config failed"},
	}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("patch_auto error should be unknown, got %+v", r)
	}
	// Pass: all 3 satisfied.
	if r := evalPatchAuto(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:               "apt",
			AutoUpdateChecked:            true,
			UnattendedUpgradesInstalled:  true,
			APTPeriodicUnattendedUpgrade: "1",
			APTDailyUpgradeTimerState:    "enabled",
		},
	}); r.Status != shared.HealthStatusPass {
		t.Fatalf("all 3 satisfied should pass, got %+v", r)
	}
	// Fail low: any one of the 3 unmet.
	for _, pf := range []shared.HealthPatchFacts{
		{PackageManager: "apt", AutoUpdateChecked: true, UnattendedUpgradesInstalled: false, APTPeriodicUnattendedUpgrade: "1", APTDailyUpgradeTimerState: "enabled"},
		{PackageManager: "apt", AutoUpdateChecked: true, UnattendedUpgradesInstalled: true, APTPeriodicUnattendedUpgrade: "0", APTDailyUpgradeTimerState: "enabled"},
		{PackageManager: "apt", AutoUpdateChecked: true, UnattendedUpgradesInstalled: true, APTPeriodicUnattendedUpgrade: "1", APTDailyUpgradeTimerState: "disabled"},
	} {
		r := evalPatchAuto(shared.HealthFacts{OSFamily: "debian", Patches: &pf})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
			t.Fatalf("unmet auto-update condition %+v should fail low, got %+v", pf, r)
		}
	}
}

func TestHealthRulePatchIndex(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	ctx := healthEvalContext{Now: now}

	// NA: old Agent.
	if r := evalPatchIndex(shared.HealthFacts{}, ctx); r.Status != shared.HealthStatusNA {
		t.Fatalf("old agent should be NA, got %+v", r)
	}
	// Unknown: unknown pkg manager.
	if r := evalPatchIndex(shared.HealthFacts{Patches: &shared.HealthPatchFacts{PackageManager: "unknown"}}, ctx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("unknown pm should be unknown, got %+v", r)
	}
	// Fail info: never refreshed.
	never := evalPatchIndex(shared.HealthFacts{Patches: &shared.HealthPatchFacts{PackageManager: "apt", IndexRefreshError: "DNS failed"}}, ctx)
	if never.Status != shared.HealthStatusFail || never.Severity != shared.HealthSeverityInfo || !strings.Contains(never.Summary, "从未成功刷新") {
		t.Fatalf("never refreshed should fail info with '从未成功刷新', got %+v", never)
	}
	// Fail info: > 7 days stale.
	stale := now.Add(-9 * 24 * time.Hour)
	old := evalPatchIndex(shared.HealthFacts{Patches: &shared.HealthPatchFacts{PackageManager: "apt", IndexRefreshedAt: &stale}}, ctx)
	if old.Status != shared.HealthStatusFail || old.Severity != shared.HealthSeverityInfo {
		t.Fatalf("9d stale index should fail info, got %+v", old)
	}
	// Pass: 1 day ago.
	fresh := now.Add(-24 * time.Hour)
	pass := evalPatchIndex(shared.HealthFacts{Patches: &shared.HealthPatchFacts{PackageManager: "apt", IndexRefreshedAt: &fresh}}, ctx)
	if pass.Status != shared.HealthStatusPass {
		t.Fatalf("1d index should pass, got %+v", pass)
	}
}

func TestHealthRuleSSHKeys(t *testing.T) {
	// NA: old Agent without SSH.Keys.
	if r, _ := evalSSHKeys(shared.HealthFacts{SSH: &shared.HealthSSHFacts{Installed: true}}, healthEvalContext{}); r.Status != shared.HealthStatusNA || !strings.Contains(r.Summary, "需要升级 Agent") {
		t.Fatalf("old agent should be NA, got %+v", r)
	}
	// Unknown: ssh_keys error.
	if r, _ := evalSSHKeys(shared.HealthFacts{Errors: map[string]string{"ssh_keys": "passwd missing"}}, healthEvalContext{}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("ssh_keys error should be unknown, got %+v", r)
	}

	edKey := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:GoodEd25519Key", Comment: "laptop"}
	weakDSA := shared.HealthAuthorizedKey{User: "ops", Type: "ssh-dss", Fingerprint: "SHA256:WeakDSAKey", Comment: "old"}
	weakRSA := shared.HealthAuthorizedKey{User: "ops", Type: "ssh-rsa", Fingerprint: "SHA256:WeakRSA1024", RSABits: 1024}
	evilKey := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:BackdoorKey", Comment: "evil"}

	// First scan establishes baseline (0 untrusted, passes if no weak keys).
	r1, vals1 := evalSSHKeys(shared.HealthFacts{
		SSH: &shared.HealthSSHFacts{Keys: &shared.HealthSSHKeysFacts{Checked: true, Keys: []shared.HealthAuthorizedKey{edKey}, HasAuthorizedKeysCommand: true}},
	}, healthEvalContext{SSHKeyBaselineInitialized: false})
	if r1.Status != shared.HealthStatusPass || len(vals1) != 1 || vals1[0] != "root:SHA256:GoodEd25519Key" {
		t.Fatalf("first scan should pass and emit baseline values: r=%+v vals=%v", r1, vals1)
	}
	if !strings.Contains(r1.Summary, "另有 AuthorizedKeysCommand，未纳入审计") {
		t.Fatalf("expected AuthorizedKeysCommand note in summary: %q", r1.Summary)
	}

	// Subsequent scan: untrusted key -> HIGH, summary names user and fingerprint, manual remediation only.
	r2, _ := evalSSHKeys(shared.HealthFacts{
		SSH: &shared.HealthSSHFacts{Keys: &shared.HealthSSHKeysFacts{Checked: true, Keys: []shared.HealthAuthorizedKey{edKey, evilKey}}},
	}, healthEvalContext{
		SSHKeyBaselineInitialized: true,
		SSHKeyBaseline:            map[string]bool{"root:SHA256:GoodEd25519Key": true},
	})
	if r2.Status != shared.HealthStatusFail || r2.Severity != shared.HealthSeverityHigh || !r2.SSHWarning {
		t.Fatalf("untrusted key should fail high with SSHWarning: %+v", r2)
	}
	if !strings.Contains(r2.Summary, "root") || !strings.Contains(r2.Summary, "SHA256:BackdoorKey") {
		t.Fatalf("summary must include user and fingerprint: %q", r2.Summary)
	}
	if r2.Remediation == nil || !strings.Contains(r2.Remediation.Debian, "ssh-keygen -lf") || strings.Contains(r2.Remediation.Debian, "sed -i") {
		t.Fatalf("remediation must use ssh-keygen -lf and never auto-delete: %+v", r2.Remediation)
	}

	// Weak keys only (in baseline) -> LOW.
	r3, _ := evalSSHKeys(shared.HealthFacts{
		SSH: &shared.HealthSSHFacts{Keys: &shared.HealthSSHKeysFacts{Checked: true, Keys: []shared.HealthAuthorizedKey{weakDSA, weakRSA}}},
	}, healthEvalContext{
		SSHKeyBaselineInitialized: true,
		SSHKeyBaseline: map[string]bool{
			"ops:SHA256:WeakDSAKey":  true,
			"ops:SHA256:WeakRSA1024": true,
		},
	})
	if r3.Status != shared.HealthStatusFail || r3.Severity != shared.HealthSeverityLow || len(r3.SSHKeys) != 2 {
		t.Fatalf("weak keys only should fail low with 2 findings: %+v", r3)
	}

	// Both untrusted and weak -> HIGH, both listed.
	r4, _ := evalSSHKeys(shared.HealthFacts{
		SSH: &shared.HealthSSHFacts{Keys: &shared.HealthSSHKeysFacts{Checked: true, Keys: []shared.HealthAuthorizedKey{weakDSA, evilKey}}},
	}, healthEvalContext{
		SSHKeyBaselineInitialized: true,
		SSHKeyBaseline:            map[string]bool{"ops:SHA256:WeakDSAKey": true},
	})
	if r4.Status != shared.HealthStatusFail || r4.Severity != shared.HealthSeverityHigh || len(r4.SSHKeys) != 2 {
		t.Fatalf("combined untrusted + weak should fail high with both listed: %+v", r4)
	}
	if r4.SSHKeys[0].Issue != "untrusted" || r4.SSHKeys[1].Issue != "weak" {
		t.Fatalf("expected untrusted sorted before weak: %+v", r4.SSHKeys)
	}
}

func TestHealthRuleSSHKeysIncompleteAuditsAndDefaultPaths(t *testing.T) {
	goodKey := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:GoodKey"}
	backdoorKey := shared.HealthAuthorizedKey{User: "root", Type: "ssh-ed25519", Fingerprint: "SHA256:BackdoorKey"}

	t.Run("oversized fails medium with explicit callout and inspection remediation", func(t *testing.T) {
		r, baseVals := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked: true,
					Keys:    []shared.HealthAuthorizedKey{goodKey},
					IncompleteFiles: []shared.HealthSSHKeyFileIssue{
						{User: "root", Path: "/root/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueOversized, Size: 71680},
					},
				},
			},
		}, healthEvalContext{SSHKeyBaselineInitialized: false})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
			t.Fatalf("oversized want fail/medium, got status=%q sev=%q", r.Status, r.Severity)
		}
		if baseVals != nil {
			t.Fatalf("incomplete audit must not return baseline values, got %v", baseVals)
		}
		if !strings.Contains(r.Summary, "授权公钥未能完整审计") {
			t.Fatalf("summary missing incomplete notice: %q", r.Summary)
		}
		if !strings.Contains(r.Summary, "/root/.ssh/authorized_keys 超过 64 KB，正常的 authorized_keys 不会这么大，可能被人为填充用来隐藏公钥") {
			t.Fatalf("summary missing oversized callout: %q", r.Summary)
		}
		if len(r.SSHKeyIncompleteFiles) != 1 || r.SSHKeyIncompleteFiles[0].Size != 71680 {
			t.Fatalf("expected incomplete files attached to result: %+v", r.SSHKeyIncompleteFiles)
		}
		if r.Remediation == nil || !strings.Contains(r.Remediation.Debian, "ls -l /root/.ssh/authorized_keys") || !strings.Contains(r.Remediation.Debian, "wc -c /root/.ssh/authorized_keys") || !strings.Contains(r.Remediation.Debian, "ssh-keygen -lf /root/.ssh/authorized_keys") {
			t.Fatalf("unexpected incomplete remediation: %+v", r.Remediation)
		}
		if strings.Contains(r.Remediation.Debian, "sed -i") || strings.Contains(r.Remediation.Debian, "truncate") {
			t.Fatalf("remediation must not auto-delete: %+v", r.Remediation)
		}
	})

	t.Run("read_error fails medium", func(t *testing.T) {
		r, _ := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked: true,
					IncompleteFiles: []shared.HealthSSHKeyFileIssue{
						{User: "ops", Path: "/home/ops/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueReadError, Error: "permission denied"},
					},
				},
			},
		}, healthEvalContext{SSHKeyBaselineInitialized: true})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
			t.Fatalf("read_error want fail/medium, got %+v", r)
		}
		if !strings.Contains(r.Summary, "授权公钥未能完整审计") || !strings.Contains(r.Actual, "permission denied") {
			t.Fatalf("unexpected read_error summary/actual: %q / %q", r.Summary, r.Actual)
		}
	})

	t.Run("truncated key count fails medium and states total", func(t *testing.T) {
		r, _ := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked:   true,
					Keys:      []shared.HealthAuthorizedKey{goodKey},
					TotalKeys: 600,
					Truncated: true,
				},
			},
		}, healthEvalContext{
			SSHKeyBaselineInitialized: true,
			SSHKeyBaseline:            map[string]bool{"root:SHA256:GoodKey": true},
		})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
			t.Fatalf("truncated want fail/medium, got %+v", r)
		}
		if !strings.Contains(r.Summary, "授权公钥未能完整审计") || !strings.Contains(r.Summary, "共 600 把") {
			t.Fatalf("truncated summary must report total keys: %q", r.Summary)
		}
		if !r.SSHKeysTruncated || r.SSHKeysTotal != 600 {
			t.Fatalf("expected structured truncation fields, got total=%d truncated=%v", r.SSHKeysTotal, r.SSHKeysTruncated)
		}
	})

	t.Run("incomplete plus untrusted key escalates to high and lists both", func(t *testing.T) {
		r, _ := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked: true,
					Keys:    []shared.HealthAuthorizedKey{goodKey, backdoorKey},
					IncompleteFiles: []shared.HealthSSHKeyFileIssue{
						{User: "root", Path: "/root/.ssh/authorized_keys", Reason: shared.SSHKeyFileIssueOversized, Size: 70000},
					},
				},
			},
		}, healthEvalContext{
			SSHKeyBaselineInitialized: true,
			SSHKeyBaseline:            map[string]bool{"root:SHA256:GoodKey": true},
		})
		if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
			t.Fatalf("untrusted + oversized must escalate to high, got status=%q sev=%q", r.Status, r.Severity)
		}
		if !strings.Contains(r.Summary, "SHA256:BackdoorKey") || !strings.Contains(r.Summary, "授权公钥未能完整审计") {
			t.Fatalf("summary must list both untrusted key and incomplete audit: %q", r.Summary)
		}
		if len(r.SSHKeys) != 1 || len(r.SSHKeyIncompleteFiles) != 1 {
			t.Fatalf("expected both findings and incomplete files attached: keys=%+v files=%+v", r.SSHKeys, r.SSHKeyIncompleteFiles)
		}
	})

	t.Run("default paths note appears in actual without changing pass status", func(t *testing.T) {
		r, _ := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked:          true,
					UsedDefaultPaths: true,
					Keys:             []shared.HealthAuthorizedKey{goodKey},
				},
			},
		}, healthEvalContext{
			SSHKeyBaselineInitialized: true,
			SSHKeyBaseline:            map[string]bool{"root:SHA256:GoodKey": true},
		})
		if r.Status != shared.HealthStatusPass {
			t.Fatalf("default paths note should not affect pass status, got %+v", r)
		}
		if !strings.Contains(r.Actual, "sshd -T 不可用，按默认路径 .ssh/authorized_keys 审计") {
			t.Fatalf("actual missing default paths note: %q", r.Actual)
		}
	})

	t.Run("legacy Phase B payload without new fields keeps original behavior", func(t *testing.T) {
		r, _ := evalSSHKeys(shared.HealthFacts{
			SSH: &shared.HealthSSHFacts{
				Keys: &shared.HealthSSHKeysFacts{
					Checked: true,
					Keys:    []shared.HealthAuthorizedKey{goodKey},
				},
			},
		}, healthEvalContext{
			SSHKeyBaselineInitialized: true,
			SSHKeyBaseline:            map[string]bool{"root:SHA256:GoodKey": true},
		})
		if r.Status != shared.HealthStatusPass || strings.Contains(r.Actual, "默认路径") {
			t.Fatalf("legacy payload behavior changed unexpectedly: %+v", r)
		}
	})
}

func TestPatchSecurityRemediationAvoidsDistUpgradeAndGuardsHighRisk(t *testing.T) {
	// 1. >8 routine packages: must recommend apt-get upgrade, never apt-get dist-upgrade.
	var routine []shared.HealthPackageUpdate
	for _, name := range []string{"curl", "git", "jq", "libcurl4", "libexpat1", "libxml2", "tar", "tzdata", "zlib1g"} {
		routine = append(routine, shared.HealthPackageUpdate{Name: name, Candidate: "2.0", Security: true})
	}
	resMany := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    len(routine),
			SecurityUpdates: len(routine),
			Updates:         routine,
		},
	})
	if resMany.Remediation == nil {
		t.Fatal("expected remediation")
	}
	if strings.Contains(resMany.Remediation.Debian, "apt-get dist-upgrade") {
		t.Fatalf("must not recommend dist-upgrade: %q", resMany.Remediation.Debian)
	}
	if !strings.Contains(resMany.Remediation.Debian, "sudo apt-get update && sudo apt-get -s upgrade") {
		t.Fatalf("expected dry-run whole-system apt-get -s upgrade command, got: %q", resMany.Remediation.Debian)
	}
	if !strings.Contains(resMany.Remediation.Debian, "kept back") {
		t.Fatalf("expected kept back guidance in routine whole-system Debian remediation, got: %q", resMany.Remediation.Debian)
	}

	// 2. High-risk kernel/SSH updates (<=8): dry-run (-s / --simulate) + VNC guidance + SSH warning.
	resHighRisk := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    2,
			SecurityUpdates: 2,
			Updates: []shared.HealthPackageUpdate{
				{Name: "linux-image-6.8.0-52-generic", Candidate: "6.8.0-52", Security: true},
				{Name: "openssh-server", Candidate: "1:9.6p1-3", Security: true},
			},
		},
	})
	if !resHighRisk.SSHWarning {
		t.Fatal("openssh-server update should set SSHWarning")
	}
	if !strings.Contains(resHighRisk.Remediation.Debian, "apt-get -s install --only-upgrade") || !strings.Contains(resHighRisk.Remediation.Debian, "VNC") {
		t.Fatalf("expected dry-run + VNC warning for high-risk packages, got: %q", resHighRisk.Remediation.Debian)
	}
	if strings.Contains(resHighRisk.Remediation.Debian, "kept back") {
		t.Fatalf("targeted install --only-upgrade remediation should not append kept back note: %q", resHighRisk.Remediation.Debian)
	}
	if !strings.Contains(resHighRisk.Remediation.Alpine, "apk upgrade --simulate") {
		t.Fatalf("expected Alpine simulate command for high-risk packages, got: %q", resHighRisk.Remediation.Alpine)
	}

	// 3. >8 packages including kernel/grub/network: dry-run upgrade + explicit warning against dist-upgrade.
	withKernel := append(append([]shared.HealthPackageUpdate{}, routine...), shared.HealthPackageUpdate{
		Name: "linux-image-6.1.0-30-amd64", Candidate: "6.1.123-1", Security: true,
	})
	resManyRisk := evalPatchSecurity(shared.HealthFacts{
		OSFamily: "debian",
		Patches: &shared.HealthPatchFacts{
			PackageManager:  "apt",
			Simulated:       true,
			TotalUpdates:    len(withKernel),
			SecurityUpdates: len(withKernel),
			Updates:         withKernel,
		},
	})
	if strings.Contains(resManyRisk.Remediation.Debian, "apt-get dist-upgrade") {
		t.Fatalf("must not emit runnable dist-upgrade command: %q", resManyRisk.Remediation.Debian)
	}
	if !strings.Contains(resManyRisk.Remediation.Debian, "sudo apt-get update && sudo apt-get -s upgrade") {
		t.Fatalf("expected dry-run upgrade command for many+high-risk packages, got: %q", resManyRisk.Remediation.Debian)
	}
	if !strings.Contains(resManyRisk.Remediation.Debian, "kept back") {
		t.Fatalf("expected kept back guidance in high-risk whole-system Debian remediation, got: %q", resManyRisk.Remediation.Debian)
	}

	// 4. patch.reboot remediation includes VNC/snapshot and /boot guidance.
	reboot := evalPatchReboot(shared.HealthFacts{
		OSFamily: "ubuntu",
		Patches: &shared.HealthPatchFacts{
			PackageManager:     "apt",
			RebootChecked:      true,
			RebootRequiredFile: true,
		},
	}, healthEvalContext{Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)})
	if reboot.Remediation == nil || !strings.Contains(reboot.Remediation.Debian, "VNC") || !strings.Contains(reboot.Remediation.Debian, "/boot") {
		t.Fatalf("reboot remediation missing VNC /boot guidance: %+v", reboot.Remediation)
	}
}

func TestBuildServerHealthReportRefreshesLegacyPatchRemediation(t *testing.T) {
	p := newTestMui(t)
	id, auth := p.enroll("legacy-patch-remediation")
	p.newAgent(auth)
	now := time.Now().UTC()

	// Seed a legacy stored health report that still carried apt-get dist-upgrade.
	legacyChecks := []shared.HealthCheckResult{
		{
			ID:            "patch.security",
			Category:      shared.HealthCategoryPatch,
			Title:         "待安装的安全更新",
			Status:        shared.HealthStatusFail,
			Severity:      shared.HealthSeverityHigh,
			Summary:       "有 12 个待安装的安全更新（含关键包：linux-image-6.1.0-30-amd64）",
			PackagesTotal: 12,
			Packages: []shared.HealthPackageUpdate{
				{Name: "linux-image-6.1.0-30-amd64", Candidate: "6.1.123-1", Security: true, Critical: true},
				{Name: "openssh-server", Candidate: "1:9.2p1-2", Security: true, Critical: true},
			},
			Remediation: &shared.HealthRemediation{
				Debian: "sudo apt-get update && sudo apt-get dist-upgrade",
				Alpine: "apk update && apk upgrade",
			},
		},
		{
			ID:       "patch.reboot",
			Category: shared.HealthCategoryPatch,
			Title:    "已装补丁但未重启",
			Status:   shared.HealthStatusFail,
			Severity: shared.HealthSeverityMedium,
			Summary:  "已安装新内核但尚未重启",
			Remediation: &shared.HealthRemediation{
				Debian: "sudo reboot   # 请在业务维护窗口执行重启",
			},
		},
	}
	if err := p.store.SaveHealthEvaluation(
		id,
		now,
		"0.6.37",
		shared.HealthFacts{OSFamily: "debian"},
		legacyChecks,
		nil,
		nil,
		0,
	); err != nil {
		t.Fatal(err)
	}

	srv, err := p.store.Server(id)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := p.app.buildServerHealthReport(srv)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Checks {
		if c.ID == "patch.security" {
			if c.Remediation == nil || strings.Contains(c.Remediation.Debian, "apt-get dist-upgrade") {
				t.Fatalf("legacy dist-upgrade was not replaced: %+v", c.Remediation)
			}
			if !strings.Contains(c.Remediation.Debian, "sudo apt-get update && sudo apt-get -s upgrade") || !c.SSHWarning {
				t.Fatalf("expected refreshed dry-run remediation and SSHWarning: %+v", c)
			}
		}
		if c.ID == "patch.reboot" {
			if c.Remediation == nil || !strings.Contains(c.Remediation.Debian, "VNC") {
				t.Fatalf("legacy reboot remediation was not refreshed: %+v", c.Remediation)
			}
		}
	}
}

