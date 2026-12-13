package server

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func uint64Ptr(v uint64) *uint64 { return &v }
func int64Ptr(v int64) *int64    { return &v }

func cleanRebootReadinessFacts(now time.Time) *shared.HealthRebootReadinessFacts {
	booted := now.Add(-10 * 24 * time.Hour)
	return &shared.HealthRebootReadinessFacts{
		TargetKernel:        "6.8.0-51-generic",
		TargetKernelChecked: true,
		TargetVmlinuzOK:     true,
		TargetInitrdOK:      true,
		TargetModulesDepOK:  true,
		FallbackKernels:     []string{"6.8.0-49-generic"},
		BootFreeBytes:       uint64Ptr(512 << 20),
		RootFreeBytes:       uint64Ptr(30 << 30),
		GrubCfgStatus:       "ok",
		GrubCfgHasTarget:    boolPtr(true),
		GrubDefault:         "0",
		GrubTimeout:         "5",
		GrubTimeoutStyle:    "menu",
		DpkgAuditChecked:    true,
		DpkgAuditClean:      true,
		FstabChecked:        true,
		FstabVerifyChecked:  true,
		SSHAutoStartChecked: true,
		SSHUnits: []shared.HealthUnitState{
			{Name: "ssh.service", State: "disabled"},
			{Name: "ssh.socket", State: "enabled"},
		},
		SSHSocketActivated:  true,
		SSHSocketPorts:      []int{12580},
		SSHPorts:            []int{12580},
		SSHDTestChecked:     true,
		SSHDTestOK:          true,
		UFWBootChecked:      true,
		UFWBootEnabled:      true,
		UFWCurrentStatus:    "active",
		UFWDefaultIncoming:  "deny",
		UFWAllowedSSHPorts:  []int{12580},
		NetChecked:          true,
		NetDefaultIface:     "eth0",
		NetPrimaryIPv4:      "203.0.113.10",
		NetPersisted:        true,
		NetPersistSource:    "/etc/netplan/50-cloud-init.yaml",
		ServiceUnitsChecked: true,
		ServiceUnits: []shared.HealthUnitState{
			{Name: "mui-agent.service", State: "enabled"},
			{Name: "mui-agent-helper.service", State: "enabled"},
			{Name: "docker.service", State: "enabled"},
		},
		DockerChecked:      true,
		DockerRunningTotal: 2,
		FailedUnitsChecked: true,
		UptimeSeconds:      int64Ptr(864000),
		BootedAt:           &booted,
	}
}

func makePendingRebootFacts(now time.Time, r *shared.HealthRebootReadinessFacts) shared.HealthFacts {
	since := now.Add(-10 * 24 * time.Hour)
	return shared.HealthFacts{
		OSFamily:   "ubuntu",
		InitSystem: "systemd",
		Patches: &shared.HealthPatchFacts{
			PackageManager:          "apt",
			RebootChecked:           true,
			RebootRequiredFile:      true,
			RebootRequiredAt:        &since,
			RunningKernel:           "6.8.0-49-generic",
			LatestInstalledKernel:   "6.8.0-51-generic",
			LatestKernelInstalledAt: &since,
			Readiness:               r,
		},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "mui-service", RestartPolicy: "unless-stopped"},
				{Name: "mui-web", RestartPolicy: "unless-stopped"},
			},
		},
	}
}

func findReadinessItem(rr *shared.HealthRebootReadiness, id string) (shared.HealthRebootReadinessItem, bool) {
	if rr == nil {
		return shared.HealthRebootReadinessItem{}, false
	}
	for _, it := range rr.Items {
		if it.ID == id {
			return it, true
		}
	}
	return shared.HealthRebootReadinessItem{}, false
}

func TestEvalPatchRebootReadinessTable(t *testing.T) {
	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)

	cases := []struct {
		name           string
		mutate         func(f *shared.HealthFacts, ctx *healthEvalContext)
		wantVerdict    string
		wantItemID     string
		wantItemStatus string
		wantRemSubstr  string
	}{
		{
			name: "old agent without readiness -> unknown",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness = nil
			},
			wantVerdict:   shared.RebootVerdictUnknown,
			wantRemSubstr: shared.RebootReadinessMinAgentVersion,
		},
		{
			name: "all checks pass including failed units informational -> safe",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.FailedUnits = []string{"foo.service"}
				f.Patches.Readiness.FailedUnitsTotal = 1
			},
			wantVerdict:    shared.RebootVerdictSafe,
			wantItemID:     "service.failed_units",
			wantItemStatus: shared.RebootItemPass,
			wantRemSubstr:  "ss -ltnp | grep -E 'sshd|:12580'",
		},
		{
			name: "target kernel missing initrd -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.TargetInitrdOK = false
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.target_kernel",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "update-initramfs",
		},
		{
			name: "no fallback kernel on ubuntu -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.FallbackKernels = nil
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.fallback_kernel",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "VNC/IPMI",
		},
		{
			name: "/boot below 30MB -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.BootFreeBytes = uint64Ptr(20 << 20)
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.disk_space",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "autoremove --purge",
		},
		{
			name: "grub.cfg missing target kernel -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.GrubCfgHasTarget = boolPtr(false)
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.grub_cfg",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "update-grub",
		},
		{
			name: "dpkg audit non-empty -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.DpkgAuditClean = false
				f.Patches.Readiness.DpkgAuditIssues = []string{"unpacked pkg foo"}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.pkg_state",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "dpkg --configure -a",
		},
		{
			name: "package manager locked -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Locked = true
				f.Patches.LockDetail = "/var/lib/dpkg/lock-frontend"
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.pkg_state",
			wantItemStatus: shared.RebootItemFail,
		},
		{
			name: "findmnt verify error -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.FstabErrorCount = 1
				f.Patches.Readiness.FstabErrors = []string{"/mnt/bad: [E] bad target"}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "boot.fstab",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "findmnt --verify",
		},
		{
			name: "ssh no enabled unit -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.SSHUnits = []shared.HealthUnitState{
					{Name: "ssh.service", State: "disabled"},
					{Name: "ssh.socket", State: "disabled"},
				}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "access.ssh_autostart",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "systemctl enable ssh.socket",
		},
		{
			name: "sshd -t failed -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.SSHDTestOK = false
				f.Patches.Readiness.SSHDTestErrors = []string{"line 12: Bad option"}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "access.sshd_syntax",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "sshd -t",
		},
		{
			name: "ufw enabled on boot, inactive now, missing SSH port -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.UFWInactiveNow = true
				f.Patches.Readiness.UFWAllowedSSHPorts = nil
				f.Patches.Readiness.UFWMissingSSHPorts = []int{12580}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "access.ufw_boot",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "ufw allow 12580/tcp",
		},
		{
			name: "mui-agent disabled -> blocked",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.ServiceUnits = []shared.HealthUnitState{
					{Name: "mui-agent.service", State: "disabled"},
					{Name: "mui-agent-helper.service", State: "enabled"},
				}
			},
			wantVerdict:    shared.RebootVerdictBlocked,
			wantItemID:     "service.mui_agent",
			wantItemStatus: shared.RebootItemFail,
			wantRemSubstr:  "systemctl enable mui-agent.service",
		},
		{
			name: "/boot between 30MB and 100MB -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.BootFreeBytes = uint64Ptr(60 << 20)
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "boot.disk_space",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "/ below 1GB -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.RootFreeBytes = uint64Ptr(700 << 20)
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "boot.disk_space",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "grub.cfg missing -> unknown item, does not block",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.GrubCfgStatus = "missing"
				f.Patches.Readiness.GrubCfgHasTarget = nil
			},
			wantVerdict:    shared.RebootVerdictSafe,
			wantItemID:     "boot.grub_cfg",
			wantItemStatus: shared.RebootItemUnknown,
		},
		{
			name: "grub.cfg unreadable -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.GrubCfgStatus = "unreadable"
				f.Patches.Readiness.GrubCfgHasTarget = nil
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "boot.grub_cfg",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "GRUB hidden timeout=0 -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.GrubTimeout = "0"
				f.Patches.Readiness.GrubTimeoutStyle = "hidden"
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "boot.grub_menu",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "network not persisted -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.NetPersisted = false
				f.Patches.Readiness.NetPersistSource = ""
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "access.network_persist",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "fstab nfs without nofail -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.FstabNetNoFail = []string{"/mnt/nfs (nfs)"}
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "boot.fstab",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "ufw enabled on boot, inactive now, SSH port allowed -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.UFWInactiveNow = true
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "access.ufw_boot",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "docker on-failure & no containers -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.DockerOnFailure = []string{"embyserver", "postgres"}
				f.Patches.Readiness.DockerOnFailureTotal = 2
				f.Patches.Readiness.DockerNoRestart = []string{"scratch"}
				f.Patches.Readiness.DockerNoRestartTotal = 1
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "service.docker_restart",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "mui-forward installed but disabled -> caution",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.ServiceUnits = append(f.Patches.Readiness.ServiceUnits,
					shared.HealthUnitState{Name: "mui-forward.service", State: "disabled"})
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "service.workload_units",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "panel host server -> caution",
			mutate: func(_ *shared.HealthFacts, ctx *healthEvalContext) {
				ctx.IsPanelHost = true
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "service.panel_host",
			wantItemStatus: shared.RebootItemWarn,
		},
		{
			name: "sshd-socket-generator port mismatch -> caution with exact message",
			mutate: func(f *shared.HealthFacts, _ *healthEvalContext) {
				f.Patches.Readiness.SSHSocketGenerated = true
				f.Patches.Readiness.SSHDPorts = []int{2222}
				f.Patches.Readiness.SSHPorts = []int{2222}
				f.Patches.Readiness.SSHSocketPorts = []int{12580}
				f.Patches.Readiness.SSHPortMismatch = true
				f.Patches.Readiness.UFWAllowedSSHPorts = []int{2222}
			},
			wantVerdict:    shared.RebootVerdictCaution,
			wantItemID:     "access.ssh_port_mismatch",
			wantItemStatus: shared.RebootItemWarn,
			wantRemSubstr:  "ss -ltnp | grep -E 'sshd|:2222'",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := makePendingRebootFacts(now, cleanRebootReadinessFacts(now))
			ctx := healthEvalContext{Now: now}
			tc.mutate(&facts, &ctx)

			res := evalPatchReboot(facts, ctx)
			if res.Status != shared.HealthStatusFail || res.Severity != shared.HealthSeverityMedium {
				t.Fatalf("patch.reboot status/severity must stay fail/medium, got %s/%s", res.Status, res.Severity)
			}
			if res.RebootReadiness == nil {
				t.Fatalf("expected RebootReadiness to be non-nil")
			}
			if res.RebootReadiness.Verdict != tc.wantVerdict {
				t.Fatalf("verdict=%q, want %q; items=%+v", res.RebootReadiness.Verdict, tc.wantVerdict, res.RebootReadiness.Items)
			}
			if tc.wantItemID != "" {
				it, ok := findReadinessItem(res.RebootReadiness, tc.wantItemID)
				if !ok {
					t.Fatalf("missing readiness item %q in %+v", tc.wantItemID, res.RebootReadiness.Items)
				}
				if it.Status != tc.wantItemStatus {
					t.Fatalf("item %q status=%q, want %q (detail=%q)", tc.wantItemID, it.Status, tc.wantItemStatus, it.Detail)
				}
			}
			if tc.wantRemSubstr != "" {
				if res.Remediation == nil || !strings.Contains(res.Remediation.Debian, tc.wantRemSubstr) {
					t.Fatalf("expected remediation to contain %q, got %+v", tc.wantRemSubstr, res.Remediation)
				}
			}
			if res.Remediation == nil || !strings.Contains(res.Remediation.Debian, "VNC") {
				t.Fatalf("remediation must always keep VNC reminder: %+v", res.Remediation)
			}
		})
	}
}

func TestEvalPatchRebootMMCatHK6CompositeAndOverviewSummary(t *testing.T) {
	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	r := cleanRebootReadinessFacts(now)
	r.GrubTimeout = "0"
	r.GrubTimeoutStyle = "hidden"
	r.DockerOnFailure = []string{"embyserver", "postgres"}
	r.DockerOnFailureTotal = 2
	facts := makePendingRebootFacts(now, r)

	res := evalPatchReboot(facts, healthEvalContext{Now: now, IsPanelHost: true})
	if res.RebootReadiness.Verdict != shared.RebootVerdictCaution {
		t.Fatalf("expected caution, got %+v", res.RebootReadiness)
	}
	if !strings.Contains(res.Summary, "可以重启，留意 3 项") {
		t.Fatalf("expected summary to include caution count, got %q", res.Summary)
	}
	for _, passID := range []string{"access.ssh_autostart", "access.sshd_syntax", "access.ufw_boot"} {
		it, ok := findReadinessItem(res.RebootReadiness, passID)
		if !ok || it.Status != shared.RebootItemPass {
			t.Fatalf("expected %s to pass, got %+v", passID, it)
		}
	}
	for _, warnID := range []string{"boot.grub_menu", "service.docker_restart", "service.panel_host"} {
		it, ok := findReadinessItem(res.RebootReadiness, warnID)
		if !ok || it.Status != shared.RebootItemWarn {
			t.Fatalf("expected %s to warn, got %+v", warnID, it)
		}
	}
	if got := buildOverviewRebootSummary([]shared.HealthCheckResult{res}); got != "需重启 · 可以重启，留意 3 项" {
		t.Fatalf("unexpected overview reboot summary: %q", got)
	}
	res.Ignored = true
	if got := buildOverviewRebootSummary([]shared.HealthCheckResult{res}); got != "" {
		t.Fatalf("ignored patch.reboot should not emit overview summary, got %q", got)
	}
}

func TestPanelHostServerDetectionAndSanitization(t *testing.T) {
	const fullCID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const shortCID = "0123456789ab"
	const otherCID = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	t.Run("detectSelfContainerID parses cgroup v1, cgroup v2, hostname fallback, and mountinfo errors", func(t *testing.T) {
		cgroupV1Mountinfo := strings.Join([]string{
			"412 398 8:1 /docker/containers/" + fullCID + "/hosts /etc/hosts rw,relatime master:1 - ext4 /dev/vda1 rw",
			"415 398 0:31 /docker/" + fullCID + " /sys/fs/cgroup/memory ro,nosuid,nodev,noexec,relatime - cgroup cgroup rw,memory",
		}, "\n")
		cgroupV2Mountinfo := strings.Join([]string{
			"812 800 259:2 /var/lib/docker/containers/" + strings.ToUpper(fullCID) + "/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sda1 rw",
			"813 800 0:27 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw",
		}, "\n")
		plainContainersMountinfo := "500 400 8:1 /containers/" + fullCID + "/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw\n"

		cases := []struct {
			name      string
			mountinfo string
			mountErr  error
			hostname  string
			hostErr   error
			want      string
		}{
			{
				name:      "cgroup v1 mountinfo",
				mountinfo: cgroupV1Mountinfo,
				hostname:  "mui-service",
				want:      fullCID,
			},
			{
				name:      "cgroup v2 mountinfo uppercase normalized",
				mountinfo: cgroupV2Mountinfo,
				hostname:  "mui-service",
				want:      fullCID,
			},
			{
				name:      "containers path without docker prefix",
				mountinfo: plainContainersMountinfo,
				hostname:  "mui-service",
				want:      fullCID,
			},
			{
				name:     "mountinfo read error falls back to 12-hex hostname",
				mountErr: errors.New("permission denied"),
				hostname: strings.ToUpper(shortCID),
				want:     shortCID,
			},
			{
				name:      "mountinfo without match and non-hex hostname returns empty",
				mountinfo: "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
				hostname:  "prod-host-01",
				want:      "",
			},
			{
				name:     "both mountinfo and hostname error return empty without panicking",
				mountErr: errors.New("not found"),
				hostErr:  errors.New("hostname failed"),
				want:     "",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := detectSelfContainerID(
					func() (string, error) { return tc.mountinfo, tc.mountErr },
					func() (string, error) { return tc.hostname, tc.hostErr },
				)
				if got != tc.want {
					t.Fatalf("detectSelfContainerID()=%q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("isPanelHostServer table", func(t *testing.T) {
		factsWithPanel := &shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					{ID: otherCID, Name: "postgres"},
					{ID: fullCID, Name: "mui-service"},
				},
			},
		}
		factsOtherHost := &shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					{ID: otherCID, Name: "nginx"},
				},
			},
		}

		cases := []struct {
			name        string
			containerID string
			overrideID  string
			dnsIPs      []netip.Addr
			server      shared.Server
			facts       *shared.HealthFacts
			want        bool
		}{
			{
				name:        "full 64-hex container ID match behind Cloudflare DNS",
				containerID: fullCID,
				dnsIPs:      []netip.Addr{netip.MustParseAddr("104.21.90.137")},
				server:      shared.Server{ID: "srv-hk6", IPv4: "216.236.63.249"},
				facts:       factsWithPanel,
				want:        true,
			},
			{
				name:        "12-hex prefix match from hostname fallback",
				containerID: shortCID,
				dnsIPs:      []netip.Addr{netip.MustParseAddr("104.21.90.137")},
				server:      shared.Server{ID: "srv-hk6", IPv4: "216.236.63.249"},
				facts:       factsWithPanel,
				want:        true,
			},
			{
				name:   "DNS IP match when not in Docker",
				dnsIPs: []netip.Addr{netip.MustParseAddr("216.236.63.249")},
				server: shared.Server{ID: "srv-hk6", IPv4: "216.236.63.249"},
				facts:  factsOtherHost,
				want:   true,
			},
			{
				name:        "neither container ID nor DNS matches",
				containerID: fullCID,
				dnsIPs:      []netip.Addr{netip.MustParseAddr("104.21.90.137")},
				server:      shared.Server{ID: "srv-hk24", IPv4: "198.51.100.24"},
				facts:       factsOtherHost,
				want:        false,
			},
			{
				name:       "PANEL_HOST_SERVER_ID override matches target",
				overrideID: "srv-custom",
				dnsIPs:     []netip.Addr{netip.MustParseAddr("104.21.90.137")},
				server:     shared.Server{ID: "srv-custom", IPv4: "198.51.100.99"},
				facts:      factsOtherHost,
				want:       true,
			},
			{
				name:        "PANEL_HOST_SERVER_ID override suppresses non-matching server even if container ID matches",
				containerID: fullCID,
				overrideID:  "srv-other",
				dnsIPs:      []netip.Addr{netip.MustParseAddr("216.236.63.249")},
				server:      shared.Server{ID: "srv-hk6", IPv4: "216.236.63.249"},
				facts:       factsWithPanel,
				want:        false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				app := &App{
					PublicURL:         "https://mui.misaka.nz",
					panelContainerID:  tc.containerID,
					panelHostServerID: tc.overrideID,
					panelHostLookup: func(_ context.Context, _ string) ([]netip.Addr, error) {
						return tc.dnsIPs, nil
					},
				}
				app.refreshPanelHostIPsCache()
				if got := app.isPanelHostServer(tc.server, tc.facts); got != tc.want {
					t.Fatalf("isPanelHostServer()=%v, want %v", got, tc.want)
				}
			})
		}
	})

	// Also verify exact warning detail text for sshd_config vs ssh.socket port mismatch.
	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	rMismatch := cleanRebootReadinessFacts(now)
	rMismatch.SSHSocketGenerated = true
	rMismatch.SSHDPorts = []int{2222}
	rMismatch.SSHPorts = []int{2222}
	rMismatch.SSHSocketPorts = []int{12580}
	rMismatch.SSHPortMismatch = true
	rMismatch.UFWAllowedSSHPorts = nil
	rMismatch.UFWMissingSSHPorts = []int{2222}
	mismatchRes := evalPatchReboot(makePendingRebootFacts(now, rMismatch), healthEvalContext{Now: now})
	if mismatchRes.RebootReadiness.Verdict != shared.RebootVerdictBlocked {
		t.Fatalf("expected blocked when UFW misses new sshd_config port 2222, got %+v", mismatchRes.RebootReadiness)
	}
	it, ok := findReadinessItem(mismatchRes.RebootReadiness, "access.ssh_port_mismatch")
	wantMsg := "sshd_config 端口（2222）与当前 ssh.socket 监听端口（12580）不一致，重启后将改为监听 2222"
	if !ok || it.Status != shared.RebootItemWarn || it.Detail != wantMsg {
		t.Fatalf("unexpected mismatch item: ok=%v item=%+v", ok, it)
	}

	// Sanitize untrusted ANSI escapes and oversize slices.
	f := shared.HealthFacts{
		Patches: &shared.HealthPatchFacts{
			Readiness: &shared.HealthRebootReadinessFacts{
				TargetKernel:     "\x1b[31m6.8.0-51\n",
				GrubCfgStatus:    "bogus",
				SSHPorts:         []int{0, 22, 70000, 22, 12580},
				SSHDTestErrors:   []string{"e1\x1b[0m", "e2", "e3", "e4"},
				DockerNoRestart:  make([]string, 25),
				FailedUnits:      make([]string, 15),
				FailedUnitsTotal: -2,
			},
		},
	}
	for i := range f.Patches.Readiness.DockerNoRestart {
		f.Patches.Readiness.DockerNoRestart[i] = "c"
	}
	for i := range f.Patches.Readiness.FailedUnits {
		f.Patches.Readiness.FailedUnits[i] = "u.service"
	}
	sanitizeIncomingHealthFacts(&f)
	r := f.Patches.Readiness
	if r.TargetKernel != "6.8.0-51" || r.GrubCfgStatus != "" {
		t.Fatalf("sanitization failed: %+v", r)
	}
	if len(r.SSHPorts) != 2 || r.SSHPorts[0] != 22 || r.SSHPorts[1] != 12580 {
		t.Fatalf("unexpected sanitized ssh ports: %v", r.SSHPorts)
	}
	if len(r.SSHDTestErrors) != 3 || r.SSHDTestErrors[0] != "e1" {
		t.Fatalf("unexpected sanitized sshd errors: %v", r.SSHDTestErrors)
	}
	if len(r.DockerNoRestart) != 20 || len(r.FailedUnits) != 10 || r.FailedUnitsTotal != 0 {
		t.Fatalf("unexpected capped lengths: docker=%d failed=%d total=%d", len(r.DockerNoRestart), len(r.FailedUnits), r.FailedUnitsTotal)
	}
}
