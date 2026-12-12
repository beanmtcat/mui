package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

const (
	// REAL output captured from `debian:12` container running isolated
	// `apt-get -s dist-upgrade` on 2026-12-06.
	sampleRealDebian12APTSim = `Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  apt libapt-pkg6.0 libpam-modules libpam-modules-bin libpam-runtime libpam0g
  libzstd1 perl-base tzdata zlib1g
10 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst perl-base [5.36.0-7+deb12u3] (5.36.0-7+deb12u4 Debian-Security:12/oldstable-security [arm64])
Conf perl-base (5.36.0-7+deb12u4 Debian-Security:12/oldstable-security [arm64])
Inst libzstd1 [1.5.4+dfsg2-5] (1.5.4+dfsg2-5+deb12u1 Debian-Security:12/oldstable-security [arm64])
Conf libzstd1 (1.5.4+dfsg2-5+deb12u1 Debian-Security:12/oldstable-security [arm64])
Inst zlib1g [1:1.2.13.dfsg-1] (1:1.2.13.dfsg-1+deb12u1 Debian-Security:12/oldstable-security [arm64])
Conf zlib1g (1:1.2.13.dfsg-1+deb12u1 Debian-Security:12/oldstable-security [arm64])
Inst libapt-pkg6.0 [2.6.1] (2.6.2 Debian-Security:12/oldstable-security [arm64])
Conf libapt-pkg6.0 (2.6.2 Debian-Security:12/oldstable-security [arm64])
Inst apt [2.6.1] (2.6.2 Debian-Security:12/oldstable-security [arm64])
Conf apt (2.6.2 Debian-Security:12/oldstable-security [arm64])
Inst libpam0g [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64])
Conf libpam0g (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64])
Inst libpam-modules-bin [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64]) [libpam-modules:arm64 on libpam-modules-bin:arm64] [libpam-modules:arm64 ]
Conf libpam-modules-bin (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64]) [libpam-modules:arm64 ]
Inst libpam-modules [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64])
Conf libpam-modules (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64])
Inst libpam-runtime [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [all])
Conf libpam-runtime (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [all])
Inst tzdata [2026c-0+deb12u1] (2026f-0+deb12u1 Debian-Security:12/oldstable-security [all])
Conf tzdata (2026f-0+deb12u1 Debian-Security:12/oldstable-security [all])
`

	// REAL output captured from `ubuntu:24.04` container running isolated
	// `apt-get -s dist-upgrade` on 2026-12-06, plus two CONSTRUCTED trailing
	// lines (a non-security noble-updates package and a newly installed kernel
	// dependency without [oldver]) to cover both branches.
	sampleRealUbuntu2404APTSim = `Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  bsdutils libblkid1 libmount1 libsmartcols1 libssl3t64 libuuid1 mount
  util-linux
8 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst bsdutils [1:2.39.3-9ubuntu6.6] (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf bsdutils (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst util-linux [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf util-linux (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst mount [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst libblkid1 [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libblkid1 (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst libmount1 [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libmount1 (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst libsmartcols1 [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libsmartcols1 (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst libssl3t64 [3.0.13-0ubuntu3.16] (3.0.13-0ubuntu3.18 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libssl3t64 (3.0.13-0ubuntu3.18 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst libuuid1 [2.39.3-9ubuntu6.6] (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libuuid1 (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf mount (2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst ca-certificates [20240203] (20240203ubuntu0.24.04.1 Ubuntu:24.04/noble-updates [all])
Inst linux-image-6.8.0-51-generic (6.8.0-51.52 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
`

	// REAL output captured from `alpine:3.22` (apk-tools 2.14.13) running
	// `apk --cache-dir ... upgrade --simulate` on 2026-12-06.
	sampleRealAlpine322APK2Sim = `(1/6) Upgrading busybox (1.37.0-r20 -> 1.37.0-r21)
(2/6) Upgrading busybox-binsh (1.37.0-r20 -> 1.37.0-r21)
(3/6) Upgrading libcrypto3 (3.5.9-r0 -> 3.5.10-r0)
(4/6) Upgrading libssl3 (3.5.9-r0 -> 3.5.10-r0)
(5/6) Upgrading ssl_client (1.37.0-r20 -> 1.37.0-r21)
(6/6) Upgrading zlib (1.3.2-r1 -> 1.4-r0)
OK: 8 MiB in 16 packages
`

	// REAL output captured from `alpine:3.23` (apk-tools 3.0.9-r0) running
	// `apk --cache-dir ... upgrade --simulate` (including right-aligned index
	// formatting `( 1/14)` and preupgrade warning) on 2026-12-06.
	sampleRealAlpine323APK3Sim = `WARNING: This simulation might not reliable as a preupgrade is available.
( 1/14) Upgrading alpine-baselayout-data (3.7.2-r0 -> 3.7.2-r1)
( 2/14) Upgrading musl (1.2.5-r24 -> 1.2.6-r3)
( 3/14) Upgrading busybox (1.37.0-r30 -> 1.37.0-r32)
( 4/14) Upgrading busybox-binsh (1.37.0-r30 -> 1.37.0-r32)
( 5/14) Upgrading alpine-baselayout (3.7.2-r0 -> 3.7.2-r1)
( 6/14) Upgrading alpine-release (3.23.8-r0 -> 3.24.4-r0)
( 7/14) Upgrading libcrypto3 (3.5.9-r0 -> 3.5.10-r0)
( 8/14) Upgrading libssl3 (3.5.9-r0 -> 3.5.10-r0)
( 9/14) Upgrading ssl_client (1.37.0-r30 -> 1.37.0-r32)
(10/14) Upgrading zlib (1.3.2-r1 -> 1.4-r0)
(11/14) Upgrading libapk (3.0.9-r0 -> 3.0.11-r0)
(12/14) Upgrading apk-tools (3.0.9-r0 -> 3.0.11-r0)
(13/14) Upgrading scanelf (1.3.8-r2 -> 1.3.9-r1)
(14/14) Upgrading musl-utils (1.2.5-r24 -> 1.2.6-r3)
OK: 8432 KiB in 16 packages
`

	// REAL output captured from `ubuntu:24.04` running `apt-config dump APT::Periodic`.
	sampleRealUbuntu2404APTConfigDump = `APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Enable "0";
`

	// CONSTRUCTED `dpkg-query -W -f=${Status}\t${Package}\t${Version}\n linux-image-*`
	// sample matching Debian 12 / Ubuntu 24.04 dpkg-query output format.
	sampleConstructedDebianKernelQuery = `install ok installed	linux-image-amd64	6.1.119-1
install ok installed	linux-image-6.1.0-27-amd64	6.1.115-1
install ok installed	linux-image-6.1.0-28-amd64	6.1.119-1
deinstall ok config-files	linux-image-6.1.0-29-amd64	6.1.120-1
install ok installed	linux-image-6.1.0-30-amd64-dbg	6.1.123-1
install ok installed	linux-image-6.1.0-26-cloud-amd64	6.1.112-1
`

	// CONSTRUCTED Alpine `apk list --installed linux-virt linux-lts` sample
	// following the exact `apk list --installed` format captured on Alpine 3.22/3.23.
	sampleConstructedAlpineKernelList = `linux-virt-6.6.63-r0 x86_64 {linux-virt} (GPL-2.0-only) [installed]
`
)

func TestParseAPTSimulateRealDebian12AndUbuntu2404(t *testing.T) {
	t.Run("Debian 12 real output", func(t *testing.T) {
		got := parseAPTSimulate(sampleRealDebian12APTSim)
		if len(got) != 10 {
			t.Fatalf("want 10 upgrades, got %d: %+v", len(got), got)
		}
		byName := map[string]shared.HealthPackageUpdate{}
		for _, u := range got {
			byName[u.Name] = u
			if !u.Security {
				t.Fatalf("expected %s to be marked security", u.Name)
			}
		}
		// Ensure trailing bracket clauses on libpam-modules-bin did not break parsing.
		pam := byName["libpam-modules-bin"]
		if pam.Current != "1.5.2-6+deb12u2" || pam.Candidate != "1.5.2-6+deb12u3" || !pam.Security {
			t.Fatalf("unexpected libpam-modules-bin parse: %+v", pam)
		}
	})

	t.Run("Ubuntu 24.04 real output plus constructed non-security and new kernel", func(t *testing.T) {
		got := parseAPTSimulate(sampleRealUbuntu2404APTSim)
		if len(got) != 10 {
			t.Fatalf("want 10 upgrades, got %d: %+v", len(got), got)
		}
		byName := map[string]shared.HealthPackageUpdate{}
		for _, u := range got {
			byName[u.Name] = u
		}
		ssl := byName["libssl3t64"]
		if ssl.Current != "3.0.13-0ubuntu3.16" || ssl.Candidate != "3.0.13-0ubuntu3.18" || !ssl.Security {
			t.Fatalf("unexpected libssl3t64: %+v", ssl)
		}
		ca := byName["ca-certificates"]
		if ca.Security {
			t.Fatalf("noble-updates only package should not be marked security: %+v", ca)
		}
		kern := byName["linux-image-6.8.0-51-generic"]
		if kern.Current != "" || kern.Candidate != "6.8.0-51.52" || !kern.Security {
			t.Fatalf("new dist-upgrade kernel package without [oldver] failed: %+v", kern)
		}
	})
}

func TestParseAPKUpgradeSimulateAPK2AndAPK3(t *testing.T) {
	t.Run("Alpine 3.22 apk 2 real output", func(t *testing.T) {
		got := parseAPKUpgradeSimulate(sampleRealAlpine322APK2Sim)
		if len(got) != 6 {
			t.Fatalf("want 6 upgrades, got %d: %+v", len(got), got)
		}
		if got[3].Name != "libssl3" || got[3].Current != "3.5.9-r0" || got[3].Candidate != "3.5.10-r0" || !got[3].Security {
			t.Fatalf("unexpected apk 2 entry: %+v", got[3])
		}
	})

	t.Run("Alpine 3.23 apk 3 real output", func(t *testing.T) {
		got := parseAPKUpgradeSimulate(sampleRealAlpine323APK3Sim)
		if len(got) != 14 {
			t.Fatalf("want 14 upgrades, got %d: %+v", len(got), got)
		}
		if got[1].Name != "musl" || got[1].Current != "1.2.5-r24" || got[1].Candidate != "1.2.6-r3" || !got[1].Security {
			t.Fatalf("unexpected apk 3 musl entry: %+v", got[1])
		}
		if got[13].Name != "musl-utils" || got[13].Candidate != "1.2.6-r3" {
			t.Fatalf("unexpected apk 3 last entry: %+v", got[13])
		}
	})
}

func TestParseAPTConfigAndKernels(t *testing.T) {
	if got := parseAPTConfigUnattendedUpgrade(sampleRealUbuntu2404APTConfigDump); got != "1" {
		t.Fatalf("want \"1\", got %q", got)
	}
	if got := parseAPTConfigUnattendedUpgrade(`APT::Periodic::Unattended-Upgrade "0";`); got != "0" {
		t.Fatalf("want \"0\", got %q", got)
	}
	if got := parseAPTConfigUnattendedUpgrade(""); got != "" {
		t.Fatalf("want empty, got %q", got)
	}

	latest := parseDebianInstalledLatestKernel(sampleConstructedDebianKernelQuery, "6.1.0-27-amd64")
	if latest != "6.1.0-28-amd64" {
		t.Fatalf("want latest Debian kernel 6.1.0-28-amd64, got %q", latest)
	}

	pkg, ver := parseAlpineInstalledKernel(sampleConstructedAlpineKernelList, "6.6.58-0-virt")
	if pkg != "linux-virt" || ver != "6.6.63-r0" {
		t.Fatalf("want linux-virt 6.6.63-r0, got %q %q", pkg, ver)
	}
}

func TestCollectAPTPatchFactsIsolatedConfigThrottleAndLocks(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	stateDir := "/var/lib/mui-agent-helper/health"
	aptLists := filepath.Join(stateDir, "apt-lists")
	aptCache := filepath.Join(stateDir, "apt-cache")
	commonPrefix := fmt.Sprintf("/usr/bin/apt-get -o Dir::State::Lists=%s -o Dir::Cache=%s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=", aptLists, aptCache)

	t.Run("fresh update clears hooks, preserves /etc/apt/apt.conf ephemerally with 0600, uses 90s timeout", func(t *testing.T) {
		privateDir := filepath.Join(stateDir, "apt-private")
		clearPath := filepath.Join(privateDir, "apt-clear-hooks.conf")
		aptConfPath := filepath.Join(privateDir, "apt.conf")
		legacyClear := filepath.Join(stateDir, "apt-clear-hooks.conf")
		legacyConf := filepath.Join(stateDir, "apt.conf")

		var seenClearConf, seenAptConf string
		var seenClearPerm, seenAptPerm, seenDirPerm os.FileMode
		env := &fakeHealthEnv{
			stateDir:  stateDir,
			now:       now,
			kernelRel: "6.8.0-49-generic",
			bins: map[string]string{
				"apt-get":    "/usr/bin/apt-get",
				"dpkg-query": "/usr/bin/dpkg-query",
				"apt-config": "/usr/bin/apt-config",
				"systemctl":  "/usr/bin/systemctl",
			},
			files: map[string]string{
				"/etc/apt/apt.conf":             `Acquire::http::Proxy "http://aptuser:s3cr3t@proxy.internal:3128";` + "\n",
				"/var/run/reboot-required.pkgs": "linux-image-6.8.0-51-generic\nlibssl3t64\n",
				legacyClear:                     "stale 0644 copy",
				legacyConf:                      "stale 0644 conf",
			},
			modTimes: map[string]time.Time{
				"/var/run/reboot-required":       now.Add(-48 * time.Hour),
				"/boot/vmlinuz-6.8.0-51-generic": now.Add(-72 * time.Hour),
			},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -o APT::Update::Error-Mode=any update":                       {out: "Reading package lists...\n"},
				commonPrefix + " -s dist-upgrade":                                             {out: sampleRealUbuntu2404APTSim},
				"/usr/bin/dpkg-query -W -f=${Status}\t${Package}\t${Version}\n linux-image-*": {out: "install ok installed\tlinux-image-6.8.0-51-generic\t6.8.0-51.52\n"},
				"/usr/bin/dpkg-query -W -f=${Status}\n unattended-upgrades":                   {out: "install ok installed\n"},
				"/usr/bin/apt-config dump APT::Periodic::Unattended-Upgrade":                  {out: sampleRealUbuntu2404APTConfigDump},
				"/usr/bin/systemctl is-enabled apt-daily-upgrade.timer":                       {out: "enabled\n"},
			},
		}
		env.onRun = func(call fakeHealthRunCall) {
			if call.Name == "/usr/bin/apt-get" && len(call.Args) > 0 && call.Args[len(call.Args)-1] == "update" {
				seenClearConf = env.files[clearPath]
				seenAptConf = env.files[aptConfPath]
				seenClearPerm = env.filePerms[clearPath]
				seenAptPerm = env.filePerms[aptConfPath]
				seenDirPerm = env.dirPerms[privateDir]
			}
		}

		facts := shared.HealthFacts{OSFamily: "ubuntu", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})

		// Ephemeral files must have existed during apt-get update with strict 0700/0600 permissions.
		if seenDirPerm != 0700 || seenClearPerm != 0600 || seenAptPerm != 0600 {
			t.Fatalf("expected 0700 dir and 0600 files during update, got dir=%o clear=%o conf=%o", seenDirPerm, seenClearPerm, seenAptPerm)
		}
		if !strings.Contains(seenClearConf, `Acquire::http::Proxy "http://aptuser:s3cr3t@proxy.internal:3128";`) {
			t.Fatalf("existing /etc/apt/apt.conf should be preserved during update: %q", seenClearConf)
		}
		if !strings.Contains(seenClearConf, "#clear APT::Update::Post-Invoke;") || !strings.Contains(seenClearConf, "#clear APT::Update::Post-Invoke-Success;") {
			t.Fatalf("missing #clear hook directives: %q", seenClearConf)
		}
		if !strings.Contains(seenAptConf, "Dir::Etc::main") {
			t.Fatalf("apt.conf missing Dir::Etc::main: %q", seenAptConf)
		}
		// After collectPatchFacts returns, neither ephemeral nor legacy copies may remain on disk.
		for _, p := range []string{clearPath, aptConfPath, legacyClear, legacyConf} {
			if _, exists := env.files[p]; exists {
				t.Fatalf("apt config copy leaked persistently on disk: %s", p)
			}
		}
		// Partial download dirs must be chowned to _apt.
		if !env.aptChowned[filepath.Join(aptLists, "partial")] || !env.aptChowned[filepath.Join(aptCache, "archives", "partial")] {
			t.Fatalf("expected partial dirs chowned to _apt: %+v", env.aptChowned)
		}

		// Verify apt-get update used 90s timeout, strict error mode, and private APT_CONFIG env var.
		foundUpdate := false
		for _, call := range env.runCalls {
			if call.Name == "/usr/bin/apt-get" && len(call.Args) > 0 && call.Args[len(call.Args)-1] == "update" {
				foundUpdate = true
				if call.Timeout != 90*time.Second {
					t.Fatalf("apt-get update timeout=%v, want 90s", call.Timeout)
				}
				hasEnv := false
				for _, ev := range call.Env {
					if ev == "APT_CONFIG="+aptConfPath {
						hasEnv = true
					}
				}
				if !hasEnv {
					t.Fatalf("apt-get update missing private APT_CONFIG env: %v", call.Env)
				}
			}
		}
		if !foundUpdate {
			t.Fatalf("expected apt-get update call")
		}

		pf := facts.Patches
		if pf == nil || !pf.Simulated || pf.TotalUpdates != 10 || pf.SecurityUpdates != 9 {
			t.Fatalf("unexpected patch facts: %+v", pf)
		}
		if !pf.RebootRequiredFile || len(pf.RebootRequiredPkgs) != 2 || pf.LatestInstalledKernel != "6.8.0-51-generic" {
			t.Fatalf("unexpected reboot facts: %+v", pf)
		}
		if !pf.UnattendedUpgradesInstalled || pf.APTPeriodicUnattendedUpgrade != "1" || pf.APTDailyUpgradeTimerState != "enabled" {
			t.Fatalf("unexpected auto-update facts: %+v", pf)
		}
	})

	t.Run("24h refresh throttle skips apt-get update when fresh", func(t *testing.T) {
		recent := now.Add(-2 * time.Hour)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			files: map[string]string{
				filepath.Join(stateDir, "apt-index-refreshed-at"): recent.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				aptLists: {"ports.ubuntu.com_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -s dist-upgrade": {out: "0 upgraded, 0 newly installed.\n"},
			},
		}
		facts := shared.HealthFacts{OSFamily: "ubuntu", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if facts.Patches.IndexRefreshAttempted {
			t.Fatalf("expected refresh skipped within 24h")
		}
		if !facts.Patches.Simulated {
			t.Fatalf("expected simulation ran against cached index")
		}
	})

	t.Run("refresh failure falls back to previous cached index and records error", func(t *testing.T) {
		stale := now.Add(-36 * time.Hour)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			files: map[string]string{
				"/etc/apt/apt.conf":                               `Acquire::http::Proxy "http://aptuser:s3cr3t@proxy.internal:3128";` + "\n",
				filepath.Join(stateDir, "apt-index-refreshed-at"): stale.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				aptLists: {"deb.debian.org_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -o APT::Update::Error-Mode=any update": {err: errors.New("apt-get: temporary failure via http://aptuser:s3cr3t@proxy.internal:3128")},
				commonPrefix + " -s dist-upgrade": {out: sampleRealDebian12APTSim},
			},
		}
		facts := shared.HealthFacts{OSFamily: "debian", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		pf := facts.Patches
		if !pf.IndexRefreshAttempted || pf.IndexRefreshError == "" {
			t.Fatalf("expected IndexRefreshError recorded: %+v", pf)
		}
		if strings.Contains(pf.IndexRefreshError, "s3cr3t") || strings.Contains(pf.IndexRefreshError, "aptuser") {
			t.Fatalf("proxy credentials leaked into IndexRefreshError: %q", pf.IndexRefreshError)
		}
		if pf.IndexRefreshedAt == nil || !pf.IndexRefreshedAt.Equal(stale) {
			t.Fatalf("expected previous IndexRefreshedAt preserved, got %v", pf.IndexRefreshedAt)
		}
		if !pf.Simulated || pf.SecurityUpdates != 10 {
			t.Fatalf("expected fallback simulation against cached index, got %+v", pf)
		}
	})

	t.Run("refresh failure on empty index never falsely passes simulation", func(t *testing.T) {
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -o APT::Update::Error-Mode=any update": {err: errors.New("network unreachable")},
			},
		}
		facts := shared.HealthFacts{OSFamily: "debian", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if facts.Patches.Simulated || facts.Errors["patch_sim"] == "" {
			t.Fatalf("expected simulated=false and patch_sim error when never refreshed: pf=%+v errs=%v", facts.Patches, facts.Errors)
		}
	})

	t.Run("dpkg lock held marks locked and skips apt", func(t *testing.T) {
		env := &fakeHealthEnv{
			stateDir:   stateDir,
			now:        now,
			bins:       map[string]string{"apt-get": "/usr/bin/apt-get"},
			posixLocks: map[string]bool{dpkgFrontendLockPath: true},
		}
		facts := shared.HealthFacts{OSFamily: "ubuntu", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if !facts.Patches.Locked || facts.Patches.Simulated {
			t.Fatalf("expected locked=true and simulated=false: %+v", facts.Patches)
		}
	})

	t.Run("more than 500 packages truncates to counts plus critical candidates", func(t *testing.T) {
		var updates []shared.HealthPackageUpdate
		for i := 0; i < 510; i++ {
			updates = append(updates, shared.HealthPackageUpdate{
				Name:      fmt.Sprintf("pkg-%03d", i),
				Current:   "1.0",
				Candidate: "1.1",
				Security:  true,
			})
		}
		updates = append(updates,
			shared.HealthPackageUpdate{Name: "openssh-server", Current: "1:9.6p1-1", Candidate: "1:9.6p1-2", Security: true},
			shared.HealthPackageUpdate{Name: "libssl3t64", Current: "3.0.13-1", Candidate: "3.0.13-2", Security: true},
		)
		pf := &shared.HealthPatchFacts{}
		applyParsedUpdates(pf, updates)
		if !pf.UpdatesTruncated || pf.TotalUpdates != 512 || pf.SecurityUpdates != 512 {
			t.Fatalf("unexpected truncation metadata: %+v", pf)
		}
		if len(pf.Updates) != 2 {
			t.Fatalf("expected only 2 critical-candidate packages retained, got %d: %+v", len(pf.Updates), pf.Updates)
		}
	})
}

func TestCollectAPKPatchFactsLockedAndAPK3(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	stateDir := "/var/lib/mui-agent-helper/health"
	apkCache := filepath.Join(stateDir, "apk-cache")

	t.Run("Alpine 3.23 apk 3 flow", func(t *testing.T) {
		env := &fakeHealthEnv{
			stateDir:  stateDir,
			now:       now,
			kernelRel: "6.6.58-0-virt",
			bins:      map[string]string{"apk": "/sbin/apk"},
			modTimes: map[string]time.Time{
				"/boot/vmlinuz-virt": now.Add(-20 * 24 * time.Hour),
			},
			runs: map[string]struct{ out string; err error }{
				fmt.Sprintf("/sbin/apk --cache-dir %s update", apkCache):             {out: "OK: 28592 distinct packages available\n"},
				fmt.Sprintf("/sbin/apk --cache-dir %s upgrade --simulate", apkCache): {out: sampleRealAlpine323APK3Sim},
				"/sbin/apk list --installed linux-virt linux-lts":                    {out: sampleConstructedAlpineKernelList},
			},
		}
		facts := shared.HealthFacts{OSFamily: "alpine", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		pf := facts.Patches
		if pf.PackageManager != "apk" || !pf.Simulated || pf.TotalUpdates != 14 || pf.SecurityUpdates != 14 {
			t.Fatalf("unexpected apk patch facts: %+v", pf)
		}
		if pf.LatestInstalledKernel != "6.6.63-r0" || pf.LatestKernelInstalledAt == nil {
			t.Fatalf("unexpected apk reboot facts: %+v", pf)
		}
	})

	t.Run("Alpine apk lock detected via /proc/locks", func(t *testing.T) {
		env := &fakeHealthEnv{
			stateDir:  stateDir,
			now:       now,
			bins:      map[string]string{"apk": "/sbin/apk"},
			procLocks: map[string]bool{apkDBLockPath: true},
		}
		facts := shared.HealthFacts{OSFamily: "alpine", Errors: map[string]string{}}
		collectPatchFacts(context.Background(), env, &facts, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if !facts.Patches.Locked || facts.Patches.Simulated {
			t.Fatalf("expected apk locked=true: %+v", facts.Patches)
		}
	})
}

func TestCollectPatchFactsSkipIndexRefreshAndSignature(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	stateDir := "/var/lib/mui-agent-helper/health"
	aptLists := filepath.Join(stateDir, "apt-lists")
	aptCache := filepath.Join(stateDir, "apt-cache")
	apkCache := filepath.Join(stateDir, "apk-cache")
	commonPrefix := fmt.Sprintf("/usr/bin/apt-get -o Dir::State::Lists=%s -o Dir::Cache=%s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=", aptLists, aptCache)

	t.Run("APT SkipIndexRefresh skips apt-get update and reports IndexRefreshDisabled", func(t *testing.T) {
		stale := now.Add(-10 * 24 * time.Hour)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			files: map[string]string{
				"/etc/apt/apt.conf":                               `Acquire::http::Proxy "http://aptuser:s3cr3t@proxy.internal:3128";` + "\n",
				filepath.Join(stateDir, "apt-index-refreshed-at"): stale.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				aptLists: {"deb.debian.org_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -o APT::Update::Error-Mode=any update": {err: errors.New("apt-get update must NOT be called")},
				commonPrefix + " -s dist-upgrade": {out: sampleRealDebian12APTSim},
			},
		}
		facts := shared.HealthFacts{OSFamily: "debian", Errors: map[string]string{}}
		collectPatchFactsWithOptions(context.Background(), env, &facts, &shared.HealthScanOptions{SkipIndexRefresh: true}, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		pf := facts.Patches
		if !pf.IndexRefreshDisabled || pf.IndexRefreshAttempted {
			t.Fatalf("expected IndexRefreshDisabled=true and IndexRefreshAttempted=false, got %+v", pf)
		}
		if !pf.Simulated || pf.SecurityUpdates != 10 {
			t.Fatalf("expected simulation against existing index, got %+v errs=%v", pf, facts.Errors)
		}
		for _, c := range env.runCalls {
			if strings.Contains(strings.Join(c.Args, " "), "update") {
				t.Fatalf("apt-get update should not have been called when SkipIndexRefresh=true, calls=%+v", env.runCalls)
			}
			for _, ev := range c.Env {
				if strings.HasPrefix(ev, "APT_CONFIG=") {
					t.Fatalf("SkipIndexRefresh=true should not create/use APT_CONFIG copy, env=%v", c.Env)
				}
			}
		}
		for p := range env.files {
			if p != "/etc/apt/apt.conf" && (strings.Contains(p, "apt-clear-hooks") || strings.HasSuffix(p, "/apt.conf")) {
				t.Fatalf("SkipIndexRefresh=true must never copy /etc/apt/apt.conf: %s", p)
			}
		}
	})

	t.Run("APT SkipIndexRefresh falls back to system /var/lib/apt/lists when isolated dir is empty", func(t *testing.T) {
		sysSimCmd := fmt.Sprintf("/usr/bin/apt-get -o Dir::Cache=%s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s dist-upgrade", aptCache)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			dirs: map[string][]string{
				"/var/lib/apt/lists": {"archive.ubuntu.com_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				sysSimCmd: {out: sampleRealUbuntu2404APTSim},
			},
		}
		facts := shared.HealthFacts{OSFamily: "ubuntu", Errors: map[string]string{}}
		collectPatchFactsWithOptions(context.Background(), env, &facts, &shared.HealthScanOptions{SkipIndexRefresh: true}, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if !facts.Patches.IndexRefreshDisabled || !facts.Patches.Simulated || facts.Patches.SecurityUpdates != 9 {
			t.Fatalf("expected system index simulation with IndexRefreshDisabled=true, got %+v errs=%v", facts.Patches, facts.Errors)
		}
	})

	t.Run("APK SkipIndexRefresh skips apk update and reports IndexRefreshDisabled", func(t *testing.T) {
		stale := now.Add(-10 * 24 * time.Hour)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apk": "/sbin/apk"},
			files: map[string]string{
				filepath.Join(stateDir, "apk-index-refreshed-at"): stale.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				apkCache: {"APKINDEX.tar.gz"},
			},
			runs: map[string]struct{ out string; err error }{
				fmt.Sprintf("/sbin/apk --cache-dir %s update", apkCache):                         {err: errors.New("apk update must NOT be called")},
				fmt.Sprintf("/sbin/apk --no-network --cache-dir %s upgrade --simulate", apkCache): {out: sampleRealAlpine322APK2Sim},
			},
		}
		facts := shared.HealthFacts{OSFamily: "alpine", Errors: map[string]string{}}
		collectPatchFactsWithOptions(context.Background(), env, &facts, &shared.HealthScanOptions{SkipIndexRefresh: true}, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		pf := facts.Patches
		if !pf.IndexRefreshDisabled || pf.IndexRefreshAttempted || !pf.Simulated || pf.TotalUpdates != 6 {
			t.Fatalf("unexpected apk SkipIndexRefresh facts: %+v errs=%v", pf, facts.Errors)
		}
		for _, c := range env.runCalls {
			if strings.Contains(strings.Join(c.Args, " "), "update") {
				t.Fatalf("apk update must not be called when SkipIndexRefresh=true, calls=%+v", env.runCalls)
			}
		}
	})

	t.Run("nil HealthScan options keeps default 24h refresh behavior", func(t *testing.T) {
		stale := now.Add(-25 * time.Hour)
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			files: map[string]string{
				"/etc/apt/apt.conf":                               `Acquire::http::Proxy "http://aptuser:s3cr3t@proxy.internal:3128";` + "\n",
				filepath.Join(stateDir, "apt-index-refreshed-at"): stale.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				aptLists: {"deb.debian.org_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				commonPrefix + " -o APT::Update::Error-Mode=any update": {out: "Hit:1 https://deb.debian.org/debian bookworm InRelease\n"},
				commonPrefix + " -s dist-upgrade": {out: sampleRealDebian12APTSim},
			},
		}
		facts := shared.HealthFacts{OSFamily: "debian", Errors: map[string]string{}}
		collectPatchFactsWithOptions(context.Background(), env, &facts, nil, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if facts.Patches.IndexRefreshDisabled || !facts.Patches.IndexRefreshAttempted {
			t.Fatalf("nil options must refresh per 24h rule and keep IndexRefreshDisabled=false: %+v", facts.Patches)
		}
	})

	t.Run("DesiredState signature covers HealthScan SkipIndexRefresh across Job StateRaw", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		state := shared.DesiredState{
			Revision:        4,
			ProtocolVersion: 1,
			HealthScan:      &shared.HealthScanOptions{SkipIndexRefresh: true},
		}
		state.Signature = shared.SignDesiredState(priv, state)

		wireJob, err := json.Marshal(shared.Job{
			ID:           "job-1",
			ServerID:     "srv-1",
			Kind:         "health.scan",
			FencingToken: "fence-1",
			State:        state,
		})
		if err != nil {
			t.Fatal(err)
		}
		var decoded shared.Job
		if err := json.Unmarshal(wireJob, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.State.HealthScan == nil || !decoded.State.HealthScan.SkipIndexRefresh {
			t.Fatalf("expected decoded HealthScan.SkipIndexRefresh=true, got %+v", decoded.State.HealthScan)
		}
		if err := shared.VerifyDesiredStateRaw(pub, decoded.StateRaw); err != nil {
			t.Fatalf("valid signed StateRaw rejected: %v", err)
		}

		// Tampering skipIndexRefresh in StateRaw must invalidate signature!
		tampered := bytes.Replace(decoded.StateRaw, []byte(`"skipIndexRefresh":true`), []byte(`"skipIndexRefresh":false`), 1)
		if bytes.Equal(tampered, decoded.StateRaw) {
			t.Fatalf("failed to construct tampered StateRaw from %s", string(decoded.StateRaw))
		}
		if err := shared.VerifyDesiredStateRaw(pub, tampered); err == nil {
			t.Fatalf("tampered skipIndexRefresh unexpectedly passed signature verification")
		}
	})
}

func TestPatchSimulateOutputTruncationExactAndOverByOne(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	stateDir := "/var/lib/mui-agent-helper/health"
	aptLists := filepath.Join(stateDir, "apt-lists")
	aptCache := filepath.Join(stateDir, "apt-cache")
	apkCache := filepath.Join(stateDir, "apk-cache")
	aptSimCmd := fmt.Sprintf("/usr/bin/apt-get -o Dir::State::Lists=%s -o Dir::Cache=%s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s dist-upgrade", aptLists, aptCache)
	apkSimCmd := fmt.Sprintf("/sbin/apk --no-network --cache-dir %s upgrade --simulate", apkCache)
	fresh := now.Add(-1 * time.Hour)

	runAPT := func(simOut string) *shared.HealthPatchFacts {
		env := &fakeHealthEnv{
			stateDir: stateDir,
			now:      now,
			bins:     map[string]string{"apt-get": "/usr/bin/apt-get"},
			files: map[string]string{
				filepath.Join(stateDir, "apt-index-refreshed-at"): fresh.Format(time.RFC3339) + "\n",
			},
			dirs: map[string][]string{
				aptLists: {"deb.debian.org_InRelease"},
			},
			runs: map[string]struct{ out string; err error }{
				aptSimCmd: {out: simOut},
			},
		}
		facts := shared.HealthFacts{OSFamily: "debian", Errors: map[string]string{}}
		collectPatchFactsWithOptions(context.Background(), env, &facts, &shared.HealthScanOptions{SkipIndexRefresh: true}, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		return facts.Patches
	}

	secLine := "Inst libssl3 [3.0.13-1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n"

	// 1. Exact healthMaxOutputBytes (512 KiB) ending in a security update -> NOT truncated, security update detected!
	padExact := strings.Repeat("#", healthMaxOutputBytes-len(secLine)-1) + "\n"
	outExact := padExact + secLine
	if len(outExact) != healthMaxOutputBytes {
		t.Fatalf("test setup error: len=%d want=%d", len(outExact), healthMaxOutputBytes)
	}
	pfExact := runAPT(outExact)
	if pfExact.SimulateOutputTruncated || pfExact.SecurityUpdates != 1 {
		t.Fatalf("exact 512 KiB must not be truncated and must detect security update: %+v", pfExact)
	}

	// 2. Exceeding by 1 byte with security update AFTER cutoff -> SimulateOutputTruncated=true, UpdatesTruncated=false, SecurityUpdates=0.
	padOver := strings.Repeat("#", healthMaxOutputBytes) + "\n"
	outOverAfter := padOver + secLine
	if len(outOverAfter) <= healthMaxOutputBytes {
		t.Fatalf("test setup error: len=%d", len(outOverAfter))
	}
	// Simulate runFixedCommandEnv keeping 512 KiB + 1 byte.
	pfOverAfter := runAPT(outOverAfter[:healthMaxOutputBytes+1])
	if !pfOverAfter.SimulateOutputTruncated || pfOverAfter.UpdatesTruncated || pfOverAfter.SecurityUpdates != 0 {
		t.Fatalf("over-by-1 output with security update after cutoff must flag SimulateOutputTruncated=true: %+v", pfOverAfter)
	}

	// 3. Exceeding by 1 byte with security update BEFORE cutoff -> SimulateOutputTruncated=true AND SecurityUpdates=1.
	padTail := strings.Repeat("#", healthMaxOutputBytes-len(secLine)+2) + "\n"
	outOverBefore := secLine + padTail
	pfOverBefore := runAPT(outOverBefore[:healthMaxOutputBytes+1])
	if !pfOverBefore.SimulateOutputTruncated || pfOverBefore.SecurityUpdates != 1 {
		t.Fatalf("over-by-1 output with security update before cutoff must preserve SecurityUpdates=1 and set SimulateOutputTruncated=true: %+v", pfOverBefore)
	}

	// 4. Complete output (<= 512 KiB) with 510 upgrades -> SimulateOutputTruncated=false, UpdatesTruncated=true, TotalUpdates=510.
	var sb strings.Builder
	for i := 0; i < 510; i++ {
		fmt.Fprintf(&sb, "Inst pkg-%03d [1.0] (1.1 Debian:12/stable [amd64])\n", i)
	}
	if sb.Len() > healthMaxOutputBytes {
		t.Fatalf("510 short Inst lines unexpectedly exceeded 512 KiB: %d", sb.Len())
	}
	pf510 := runAPT(sb.String())
	if pf510.SimulateOutputTruncated || !pf510.UpdatesTruncated || pf510.TotalUpdates != 510 {
		t.Fatalf("complete 510-pkg output must set UpdatesTruncated=true and SimulateOutputTruncated=false: %+v", pf510)
	}

	// 5. APK simulation exceeding 512 KiB -> SimulateOutputTruncated=true.
	apkOver := "(1/1) Upgrading busybox (1.36.1-r28 -> 1.36.1-r29)\n" + strings.Repeat(" ", healthMaxOutputBytes) + "\n"
	envAPK := &fakeHealthEnv{
		stateDir: stateDir,
		now:      now,
		bins:     map[string]string{"apk": "/sbin/apk"},
		files: map[string]string{
			filepath.Join(stateDir, "apk-index-refreshed-at"): fresh.Format(time.RFC3339) + "\n",
		},
		dirs: map[string][]string{
			apkCache: {"APKINDEX.tar.gz"},
		},
		runs: map[string]struct{ out string; err error }{
			apkSimCmd: {out: apkOver[:healthMaxOutputBytes+1]},
		},
	}
	factsAPK := shared.HealthFacts{OSFamily: "alpine", Errors: map[string]string{}}
	collectPatchFactsWithOptions(context.Background(), envAPK, &factsAPK, &shared.HealthScanOptions{SkipIndexRefresh: true}, func(k string, err error) {
		factsAPK.Errors[k] = err.Error()
	})
	if !factsAPK.Patches.SimulateOutputTruncated || factsAPK.Patches.SecurityUpdates != 1 {
		t.Fatalf("APK over-512KiB simulation must flag SimulateOutputTruncated=true and keep parsed count=1: %+v", factsAPK.Patches)
	}
}
