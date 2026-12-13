package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func baseUbuntu2404RebootEnv() *fakeHealthEnv {
	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	return &fakeHealthEnv{
		now:       now,
		stateDir:  "/var/lib/mui-agent-helper/health",
		kernelRel: "6.8.0-49-generic",
		bins: map[string]string{
			"apt-get":    "/usr/bin/apt-get",
			"dpkg-query": "/usr/bin/dpkg-query",
			"dpkg":       "/usr/bin/dpkg",
			"apt-config": "/usr/bin/apt-config",
			"systemctl":  "/usr/bin/systemctl",
			"sshd":       "/usr/sbin/sshd",
			"ufw":        "/usr/sbin/ufw",
			"ss":         "/usr/bin/ss",
			"findmnt":    "/usr/bin/findmnt",
			"ip":         "/usr/sbin/ip",
		},
		exists: map[string]bool{
			"/run/systemd/system":                       true,
			"/lib/modules/6.8.0-51-generic/modules.dep": true,
			"/lib/modules/6.8.0-49-generic/modules.dep": true,
		},
		modTimes: map[string]time.Time{
			"/var/run/reboot-required":       now.Add(-48 * time.Hour),
			"/boot/vmlinuz-6.8.0-51-generic": now.Add(-48 * time.Hour),
		},
		dirs: map[string][]string{
			"/var/lib/mui-agent-helper/health/apt-lists": {"archive_Packages"},
			"/boot": {
				"vmlinuz-6.8.0-51-generic",
				"initrd.img-6.8.0-51-generic",
				"vmlinuz-6.8.0-49-generic",
				"initrd.img-6.8.0-49-generic",
			},
			"/etc/netplan": {"50-cloud-init.yaml"},
		},
		fileSizes: map[string]int64{
			"/boot/vmlinuz-6.8.0-51-generic":    14_000_000,
			"/boot/initrd.img-6.8.0-51-generic": 64_000_000,
			"/boot/vmlinuz-6.8.0-49-generic":    14_000_000,
			"/boot/initrd.img-6.8.0-49-generic": 63_000_000,
		},
		fsFree: map[string]fakeFSFree{
			"/":     {avail: 40 << 30, dev: 10},
			"/boot": {avail: 512 << 20, dev: 11},
		},
		files: map[string]string{
			"/etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n",
			"/etc/passwd":     sampleUbuntu2404Passwd,
			"/etc/shadow":     sampleUbuntu2404Shadow,
			"/var/lib/mui-agent-helper/health/apt-index-refreshed-at": now.Add(-time.Hour).Format(time.RFC3339) + "\n",
			"/var/run/reboot-required":      "*** System restart required ***\n",
			"/var/run/reboot-required.pkgs": "linux-image-6.8.0-51-generic\n",
			"/boot/grub/grub.cfg":           "menuentry 'Ubuntu' {\n  linux /vmlinuz-6.8.0-51-generic root=/dev/sda1\n}\n",
			"/etc/default/grub":             "GRUB_DEFAULT=0\nGRUB_TIMEOUT_STYLE=hidden\nGRUB_TIMEOUT=0\n",
			"/etc/fstab":                    "UUID=1111 / ext4 defaults 0 1\nUUID=2222 /boot ext4 defaults 0 2\n",
			"/etc/ufw/ufw.conf":             "ENABLED=yes\nLOGLEVEL=low\n",
			"/etc/default/ufw":              "DEFAULT_INPUT_POLICY=\"DROP\"\n",
			"/etc/ufw/user.rules":           "*filter\n-A ufw-user-input -p tcp --dport 12580 -j ACCEPT\nCOMMIT\n",
			"/etc/ufw/user6.rules":          "*filter\n-A ufw6-user-input -p tcp --dport 12580 -j ACCEPT\nCOMMIT\n",
			"/etc/netplan/50-cloud-init.yaml": "network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses:\n        - 203.0.113.10/24\n",
			"/proc/uptime": "864000.50 1728000.00\n",
		},
		runs: map[string]struct {
			out string
			err error
		}{
			"/usr/sbin/sshd -T":                              {out: "port 12580\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"},
			"/usr/sbin/sshd -T -C user=root,host=,addr=":     {out: "port 12580\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"},
			"/usr/sbin/sshd -t":                              {out: ""},
			"/usr/sbin/ufw status verbose":                   {out: "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n12580/tcp                  ALLOW IN    Anywhere\n"},
			"/usr/bin/ss -H -lntp":                           {out: "LISTEN 0 128 0.0.0.0:12580 0.0.0.0:* users:((\"systemd\",pid=1,fd=42))\n"},
			"/usr/bin/dpkg-query -W -f=${Status}\t${Package}\t${Version}\n linux-image-*": {
				out: "install ok installed\tlinux-image-6.8.0-49-generic\t6.8.0-49.49\ninstall ok installed\tlinux-image-6.8.0-51-generic\t6.8.0-51.52\n",
			},
			"/usr/bin/dpkg-query -W -f=${Status}\n unattended-upgrades":                                {out: "install ok installed\n"},
			"/usr/bin/dpkg-query -W -f=${Package}\t${Version}\t${db:Status-Abbrev}\n":                  {out: ""},
			"/usr/bin/apt-config dump APT::Periodic::Unattended-Upgrade":                               {out: "APT::Periodic::Unattended-Upgrade \"1\";\n"},
			"/usr/bin/systemctl is-enabled apt-daily-upgrade.timer":                                    {out: "enabled\n"},
			"/usr/bin/apt-get -o Dir::State::Lists=/var/lib/mui-agent-helper/health/apt-lists -o Dir::Cache=/var/lib/mui-agent-helper/health/apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s dist-upgrade": {out: "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"},
			"/usr/bin/dpkg --audit":                                 {out: ""},
			"/usr/bin/findmnt --verify --tab-file /etc/fstab":       {out: "0 parse errors, 0 errors, 0 warnings\n"},
			"/usr/bin/systemctl is-enabled ssh.service":             {out: "disabled\n", err: errors.New("exit status 1")},
			"/usr/bin/systemctl is-enabled sshd.service":            {out: "alias\n", err: errors.New("exit status 1")},
			"/usr/bin/systemctl is-enabled ssh.socket":              {out: "enabled\n"},
			"/usr/bin/systemctl is-enabled sshd.socket":             {out: "Failed to get unit file state for sshd.socket: No such file or directory\n", err: errors.New("exit status 1")},
			"/usr/bin/systemctl show ssh.socket -p Listen":          {out: "Listen=[::]:12580 (Stream)\n"},
			"/usr/sbin/ip -4 route show default":                    {out: "default via 203.0.113.1 dev eth0 proto static src 203.0.113.10\n"},
			"/usr/sbin/ip -4 -o addr show dev eth0 scope global":    {out: "2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\n"},
			"/usr/sbin/ip -6 -o addr show dev eth0 scope global":    {out: ""},
			"/usr/bin/systemctl is-enabled mui-agent.service":        {out: "enabled\n"},
			"/usr/bin/systemctl is-enabled mui-agent-helper.service": {out: "enabled\n"},
			"/usr/bin/systemctl is-enabled mui-sing-box.service":     {out: "enabled\n"},
			"/usr/bin/systemctl is-enabled mui-core.service":         {out: "Failed to get unit file state for mui-core.service: No such file or directory\n", err: errors.New("exit status 1")},
			"/usr/bin/systemctl is-enabled mui-forward.service":      {out: "Failed to get unit file state for mui-forward.service: No such file or directory\n", err: errors.New("exit status 1")},
			"/usr/bin/systemctl --failed --no-legend":                {out: ""},
		},
	}
}

func TestRebootReadinessUbuntu2404SocketSSH(t *testing.T) {
	env := baseUbuntu2404RebootEnv()
	facts := collectHealthFacts(context.Background(), env)
	if facts.Patches == nil || facts.Patches.Readiness == nil {
		t.Fatalf("expected Readiness to be collected when reboot is required, got nil")
	}
	r := facts.Patches.Readiness
	if r.TargetKernel != "6.8.0-51-generic" || !r.TargetVmlinuzOK || !r.TargetInitrdOK || !r.TargetModulesDepOK {
		t.Fatalf("unexpected target kernel facts: %+v", r)
	}
	if !slices.Equal(r.FallbackKernels, []string{"6.8.0-49-generic"}) {
		t.Fatalf("unexpected fallback kernels: %#v", r.FallbackKernels)
	}
	if r.GrubCfgStatus != "ok" || r.GrubCfgHasTarget == nil || !*r.GrubCfgHasTarget {
		t.Fatalf("expected grub.cfg ok with target kernel, got status=%q hasTarget=%v", r.GrubCfgStatus, r.GrubCfgHasTarget)
	}
	if r.GrubTimeout != "0" || r.GrubTimeoutStyle != "hidden" {
		t.Fatalf("expected GRUB_TIMEOUT=0 / hidden, got %q / %q", r.GrubTimeout, r.GrubTimeoutStyle)
	}
	if !r.SSHSocketActivated || !slices.Equal(r.SSHPorts, []int{12580}) {
		t.Fatalf("expected socket-activated SSH port 12580, got socket=%v ports=%v", r.SSHSocketActivated, r.SSHPorts)
	}
	if !r.SSHDTestChecked || !r.SSHDTestOK {
		t.Fatalf("expected sshd -t pass, got checked=%v ok=%v errs=%v", r.SSHDTestChecked, r.SSHDTestOK, r.SSHDTestErrors)
	}
	if !r.UFWBootChecked || !r.UFWBootEnabled || r.UFWInactiveNow || !slices.Equal(r.UFWAllowedSSHPorts, []int{12580}) || len(r.UFWMissingSSHPorts) != 0 {
		t.Fatalf("expected UFW boot allow port 12580, got %+v", r)
	}
	if !r.NetChecked || !r.NetPersisted || r.NetDefaultIface != "eth0" || r.NetPrimaryIPv4 != "203.0.113.10" {
		t.Fatalf("expected persisted netplan eth0, got %+v", r)
	}
	if r.UptimeSeconds == nil || *r.UptimeSeconds != 864000 || r.BootedAt == nil {
		t.Fatalf("expected uptime 864000s, got %v / %v", r.UptimeSeconds, r.BootedAt)
	}
	// Verify every readiness command used timeout <= 5s.
	for _, call := range env.runCalls {
		if call.Name == "/usr/sbin/sshd" && len(call.Args) == 1 && call.Args[0] == "-t" {
			if call.Timeout <= 0 || call.Timeout > 5*time.Second {
				t.Fatalf("expected sshd -t timeout <= 5s, got %v", call.Timeout)
			}
		}
	}
}

func TestRebootReadinessScenarios(t *testing.T) {
	t.Run("sshd -t failure captures first 3 lines", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		env.runs["/usr/sbin/sshd -t"] = struct {
			out string
			err error
		}{
			out: "/etc/ssh/sshd_config line 42: Bad configuration option: FooBar\nline 43: err2\nline 44: err3\nline 45: err4\n",
			err: errors.New("exit status 255"),
		}
		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.SSHDTestChecked || r.SSHDTestOK {
			t.Fatalf("expected sshd -t fail, got checked=%v ok=%v", r.SSHDTestChecked, r.SSHDTestOK)
		}
		if len(r.SSHDTestErrors) != 3 || !strings.Contains(r.SSHDTestErrors[0], "Bad configuration option") {
			t.Fatalf("expected 3 error lines, got %#v", r.SSHDTestErrors)
		}
	})

	t.Run("ufw enabled on boot but currently inactive and missing port 22", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		env.runs["/usr/sbin/sshd -T"] = struct{ out string; err error }{out: sampleDebian12SSHD}
		env.runs["/usr/sbin/sshd -T -C user=root,host=,addr="] = struct{ out string; err error }{out: sampleDebian12SSHD}
		env.runs["/usr/bin/systemctl is-enabled ssh.service"] = struct{ out string; err error }{out: "enabled\n"}
		env.runs["/usr/bin/systemctl is-enabled ssh.socket"] = struct{ out string; err error }{out: "disabled\n", err: errors.New("exit status 1")}
		env.runs["/usr/sbin/ufw status verbose"] = struct{ out string; err error }{out: "Status: inactive\n"}
		env.files["/etc/ufw/user.rules"] = "*filter\n-A ufw-user-input -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
		env.files["/etc/ufw/user6.rules"] = "*filter\n-A ufw6-user-input -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"

		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.UFWBootEnabled || !r.UFWInactiveNow || r.UFWDefaultIncoming != "deny" {
			t.Fatalf("expected ufw boot enabled + inactive now + default deny, got %+v", r)
		}
		if !slices.Equal(r.UFWMissingSSHPorts, []int{22}) {
			t.Fatalf("expected missing SSH port [22], got %v", r.UFWMissingSSHPorts)
		}
	})

	t.Run("target kernel missing initrd", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		delete(env.fileSizes, "/boot/initrd.img-6.8.0-51-generic")
		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.TargetKernelChecked || !r.TargetVmlinuzOK || r.TargetInitrdOK {
			t.Fatalf("expected vmlinuz ok and initrd missing, got %+v", r)
		}
	})

	t.Run("grub.cfg missing reports missing without failing", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		delete(env.files, "/boot/grub/grub.cfg")
		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if r.GrubCfgStatus != "missing" || r.GrubCfgHasTarget != nil {
			t.Fatalf("expected grubCfgStatus=missing, got %q hasTarget=%v", r.GrubCfgStatus, r.GrubCfgHasTarget)
		}
	})

	t.Run("fstab with nfs lacking nofail/_netdev", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		env.files["/etc/fstab"] = strings.Join([]string{
			"UUID=1111 / ext4 defaults 0 1",
			"10.0.0.5:/export/data /mnt/nfs nfs defaults 0 0",
			"10.0.0.5:/export/safe1 /mnt/safe1 nfs4 defaults,_netdev 0 0",
			"//10.0.0.6/share /mnt/safe2 cifs defaults,nofail 0 0",
			"//10.0.0.7/share /mnt/badcifs smb3 rw 0 0",
		}, "\n")
		env.runs["/usr/bin/findmnt --verify --tab-file /etc/fstab"] = struct{ out string; err error }{
			out: "/mnt/nfs\n   [W] non-bind mount source\n0 parse errors, 0 errors, 1 warning\n",
		}
		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.FstabChecked || !r.FstabVerifyChecked || r.FstabErrorCount != 0 || r.FstabWarningCount != 1 {
			t.Fatalf("unexpected fstab verify counts: %+v", r)
		}
		want := []string{"/mnt/nfs (nfs)", "/mnt/badcifs (smb3)"}
		if !slices.Equal(r.FstabNetNoFail, want) {
			t.Fatalf("expected fstabNetNoFail=%v, got %v", want, r.FstabNetNoFail)
		}
	})

	t.Run("Alpine OpenRC extlinux basic path", func(t *testing.T) {
		now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
		env := &fakeHealthEnv{
			now:       now,
			stateDir:  "/var/lib/mui-agent-helper/health",
			kernelRel: "6.6.58-0-lts",
			openRC:    true,
			bins: map[string]string{
				"apk":       "/sbin/apk",
				"rc-update": "/sbin/rc-update",
				"sshd":      "/usr/sbin/sshd",
				"ip":        "/sbin/ip",
				"netstat":   "/bin/netstat",
			},
			exists: map[string]bool{
				"/etc/init.d/sshd":             true,
				"/etc/init.d/mui-agent":        true,
				"/etc/init.d/mui-agent-helper": true,
				"/etc/init.d/mui-sing-box":     true,
			},
			modTimes: map[string]time.Time{
				"/boot/vmlinuz-lts": now.Add(-24 * time.Hour),
			},
			dirs: map[string][]string{
				"/var/lib/mui-agent-helper/health/apk-cache": {"APKINDEX.tar.gz"},
				"/boot": {"vmlinuz-lts", "initramfs-lts", "extlinux.conf"},
			},
			fileSizes: map[string]int64{
				"/boot/vmlinuz-lts":   9_000_000,
				"/boot/initramfs-lts": 18_000_000,
			},
			fsFree: map[string]fakeFSFree{
				"/":     {avail: 10 << 30, dev: 1},
				"/boot": {avail: 10 << 30, dev: 1},
			},
			files: map[string]string{
				"/etc/os-release": "ID=alpine\nVERSION_ID=3.22.0\nPRETTY_NAME=\"Alpine Linux v3.22\"\n",
				"/etc/passwd":     sampleAlpine322Passwd,
				"/etc/shadow":     sampleAlpine322Shadow,
				"/var/lib/mui-agent-helper/health/apk-index-refreshed-at": now.Add(-time.Hour).Format(time.RFC3339) + "\n",
				"/etc/fstab":              "UUID=aaaa / ext4 defaults 0 1\n",
				"/etc/network/interfaces": "auto eth0\niface eth0 inet dhcp\n",
				"/proc/uptime":            "7200.00 14400.00\n",
			},
			runs: map[string]struct{ out string; err error }{
				"/usr/sbin/sshd -T":                          {out: sampleAlpine322SSHD},
				"/usr/sbin/sshd -T -C user=root,host=,addr=": {out: sampleAlpine322SSHD},
				"/usr/sbin/sshd -t":                          {out: ""},
				"/bin/netstat -lntp":                         {out: sampleAlpine322Netstat},
				"/sbin/apk --cache-dir /var/lib/mui-agent-helper/health/apk-cache upgrade --simulate": {out: "OK: 50 MiB in 30 packages\n"},
				"/sbin/apk list --installed linux-virt linux-lts": {
					out: "linux-lts-6.6.65-r0 x86_64 {linux-lts} (GPL-2.0-only) [installed]\n",
				},
				"/sbin/apk list --installed": {out: ""},
				"/sbin/rc-update show": {
					out: "                 sshd | default\n            mui-agent | default\n     mui-agent-helper | default\n         mui-sing-box | default\n",
				},
				"/sbin/ip -4 route show default":                 {out: "default via 198.51.100.1 dev eth0\n"},
				"/sbin/ip -4 -o addr show dev eth0 scope global": {out: "2: eth0    inet 198.51.100.20/24 scope global eth0\n"},
				"/sbin/ip -6 -o addr show dev eth0 scope global": {out: ""},
			},
		}

		facts := collectHealthFacts(context.Background(), env)
		if facts.Patches == nil || facts.Patches.Readiness == nil {
			t.Fatalf("expected Alpine Readiness when newer kernel installed")
		}
		r := facts.Patches.Readiness
		if r.TargetKernelFlavor != "lts" || !r.TargetVmlinuzOK || !r.TargetInitrdOK {
			t.Fatalf("expected Alpine lts kernel complete, got %+v", r)
		}
		if r.GrubCfgStatus != "missing" {
			t.Fatalf("expected extlinux Alpine grubCfgStatus=missing, got %q", r.GrubCfgStatus)
		}
		if !r.SSHAutoStartChecked || len(r.SSHUnits) != 1 || r.SSHUnits[0].Name != "sshd" || r.SSHUnits[0].State != "enabled" {
			t.Fatalf("expected OpenRC sshd enabled, got %+v", r.SSHUnits)
		}
		if !r.NetPersisted || r.NetPersistSource != "/etc/network/interfaces" {
			t.Fatalf("expected /etc/network/interfaces persistence, got %+v", r)
		}
	})

	t.Run("skipped completely when reboot is not needed", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		delete(env.modTimes, "/var/run/reboot-required")
		delete(env.files, "/var/run/reboot-required")
		env.kernelRel = "6.8.0-51-generic" // matches latest installed kernel

		facts := collectHealthFacts(context.Background(), env)
		if facts.Patches == nil {
			t.Fatalf("expected Patches facts")
		}
		if facts.Patches.Readiness != nil {
			t.Fatalf("expected Readiness to be nil when no reboot is needed, got %+v", facts.Patches.Readiness)
		}
		for _, call := range env.runCalls {
			if call.Name == "/usr/bin/findmnt" || call.Name == "/usr/bin/dpkg" || (call.Name == "/usr/sbin/sshd" && len(call.Args) == 1 && call.Args[0] == "-t") {
				t.Fatalf("readiness command should not run when reboot is not needed: %+v", call)
			}
		}
	})
}

func TestUFWUserRulesAllowsTCPPort(t *testing.T) {
	rules := `
*filter
### tuple ### allow tcp 12580 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 12580 -j ACCEPT
### tuple ### limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 2222 -j ufw-user-limit-accept
-A ufw-user-input -p tcp -m multiport --dports 2200,2201:2205 -j ACCEPT
-A ufw-user-input -p udp --dport 9999 -j ACCEPT
-A ufw-user-input -p tcp --dport 23 -j DROP
-A ufw-user-input -p tcp --dport 23 -j ACCEPT
COMMIT
`
	for port, want := range map[int]bool{
		12580: true,
		2222:  true,
		2200:  true,
		2203:  true,
		9999:  false, // udp only
		23:    false, // earlier unconditional DROP
		22:    false, // absent
	} {
		if got := ufwUserRulesAllowsTCPPort(rules, port); got != want {
			t.Errorf("port %d: got %v, want %v", port, got, want)
		}
	}
}

func TestRebootReadinessDockerPoliciesAndSocketGeneratorFallback(t *testing.T) {
	t.Run("docker restart policies bucketed and sorted", func(t *testing.T) {
		facts := &shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					{Name: "nginx", RestartPolicy: "unless-stopped"},
					{Name: "redis", RestartPolicy: "always"},
					{Name: "embyserver", RestartPolicy: "on-failure"},
					{Name: "postgres", RestartPolicy: "on-failure"},
					{Name: "oneoff", RestartPolicy: "no"},
					{Name: "empty-policy", RestartPolicy: ""},
					{Name: "failed-inspect", RestartPolicy: "", InspectError: "timeout"},
				},
			},
		}
		r := &shared.HealthRebootReadinessFacts{}
		collectRebootDockerPolicies(facts, r)
		if !r.DockerChecked || r.DockerRunningTotal != 7 {
			t.Fatalf("unexpected docker checked/total: %+v", r)
		}
		if !slices.Equal(r.DockerNoRestart, []string{"empty-policy", "oneoff"}) || r.DockerNoRestartTotal != 2 {
			t.Fatalf("unexpected no-restart list: %v (total=%d)", r.DockerNoRestart, r.DockerNoRestartTotal)
		}
		if !slices.Equal(r.DockerOnFailure, []string{"embyserver", "postgres"}) || r.DockerOnFailureTotal != 2 {
			t.Fatalf("unexpected on-failure list: %v (total=%d)", r.DockerOnFailure, r.DockerOnFailureTotal)
		}
	})

	t.Run("ssh.socket generator fallback when systemctl show fails", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		delete(env.runs, "/usr/bin/systemctl show ssh.socket -p Listen")
		env.dirs["/run/systemd/generator/ssh.socket.d"] = []string{"addresses.conf"}
		env.files["/run/systemd/generator/ssh.socket.d/addresses.conf"] = "# Automatically generated by sshd-socket-generator\n[Socket]\nListenStream=\nListenStream=0.0.0.0:12580\nListenStream=[::]:12580\n"
		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.SSHSocketActivated || !r.SSHSocketGenerated || r.SSHPortMismatch || !slices.Equal(r.SSHPorts, []int{12580}) {
			t.Fatalf("expected generator fallback port [12580], got socket=%v gen=%v mismatch=%v ports=%v", r.SSHSocketActivated, r.SSHSocketGenerated, r.SSHPortMismatch, r.SSHPorts)
		}
	})

	t.Run("sshd-socket-generator present with sshd_config port differing from active socket -> uses sshd -T port, marks mismatch, checks UFW on new port", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		env.dirs["/run/systemd/generator/ssh.socket.d"] = []string{"addresses.conf"}
		env.files["/run/systemd/generator/ssh.socket.d/addresses.conf"] = "# Automatically generated by sshd-socket-generator\n[Socket]\nListenStream=\nListenStream=[::]:12580\n"
		// Admin changed sshd_config to Port 2222 without daemon-reload; ssh.socket still listens on 12580.
		env.runs["/usr/sbin/sshd -T"] = struct{ out string; err error }{out: "port 2222\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"}
		env.runs["/usr/sbin/sshd -T -C user=root,host=,addr="] = struct{ out string; err error }{out: "port 2222\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"}
		env.runs["/usr/bin/systemctl show ssh.socket -p Listen"] = struct{ out string; err error }{out: "Listen=[::]:12580 (Stream)\n"}
		// UFW only allows old port 12580, NOT new boot port 2222.
		env.files["/etc/ufw/user.rules"] = "*filter\n-A ufw-user-input -p tcp --dport 12580 -j ACCEPT\nCOMMIT\n"
		env.files["/etc/ufw/user6.rules"] = "*filter\n-A ufw6-user-input -p tcp --dport 12580 -j ACCEPT\nCOMMIT\n"

		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.SSHSocketActivated || !r.SSHSocketGenerated || !r.SSHPortMismatch {
			t.Fatalf("expected socket+generated+mismatch, got activated=%v generated=%v mismatch=%v", r.SSHSocketActivated, r.SSHSocketGenerated, r.SSHPortMismatch)
		}
		if !slices.Equal(r.SSHPorts, []int{2222}) || !slices.Equal(r.SSHDPorts, []int{2222}) || !slices.Equal(r.SSHSocketPorts, []int{12580}) {
			t.Fatalf("unexpected ports: boot=%v sshd=%v socket=%v", r.SSHPorts, r.SSHDPorts, r.SSHSocketPorts)
		}
		if !slices.Equal(r.UFWMissingSSHPorts, []int{2222}) || len(r.UFWAllowedSSHPorts) != 0 {
			t.Fatalf("expected UFW to check new boot port 2222 and report missing, got allowed=%v missing=%v", r.UFWAllowedSSHPorts, r.UFWMissingSSHPorts)
		}
	})

	t.Run("no sshd-socket-generator file (manual ssh.socket override) keeps socket port", func(t *testing.T) {
		env := baseUbuntu2404RebootEnv()
		// sshd_config still says default port 22, but manual ssh.socket override listens on 12580 (no generator file).
		env.runs["/usr/sbin/sshd -T"] = struct{ out string; err error }{out: "port 22\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"}
		env.runs["/usr/sbin/sshd -T -C user=root,host=,addr="] = struct{ out string; err error }{out: "port 22\npermitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\n"}
		env.runs["/usr/bin/systemctl show ssh.socket -p Listen"] = struct{ out string; err error }{out: "Listen=[::]:12580 (Stream)\n"}

		facts := collectHealthFacts(context.Background(), env)
		r := facts.Patches.Readiness
		if !r.SSHSocketActivated || r.SSHSocketGenerated || r.SSHPortMismatch {
			t.Fatalf("expected manual socket override without generator/mismatch, got activated=%v generated=%v mismatch=%v", r.SSHSocketActivated, r.SSHSocketGenerated, r.SSHPortMismatch)
		}
		if !slices.Equal(r.SSHPorts, []int{12580}) {
			t.Fatalf("expected manual socket port [12580], got %v", r.SSHPorts)
		}
		if !slices.Equal(r.UFWAllowedSSHPorts, []int{12580}) || len(r.UFWMissingSSHPorts) != 0 {
			t.Fatalf("expected UFW allowed [12580], got allowed=%v missing=%v", r.UFWAllowedSSHPorts, r.UFWMissingSSHPorts)
		}
	})
}
