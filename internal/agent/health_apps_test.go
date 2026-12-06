package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"mui/internal/shared"
)

const sampleDebian12DpkgQuery = `adduser	3.134	ii 
apt	2.6.1	ii 
base-files	12.4+deb12u8	ii 
libc6:amd64	2.36-9+deb12u9	ii 
libssl3:amd64	3.0.15-1~deb12u1	ii 
nginx	1.22.1-9	ii 
openssh-server	1:9.2p1-2+deb12u3	ii 
openssl	3.0.15-1~deb12u1	ii 
postgresql-15	15.8-0+deb12u1	ii 
postgresql-15-postgis-3	3.3.2+dfsg-1	ii 
redis-server	5:7.0.15-1~deb12u1	rc 
sudo	1.9.13p3-1+deb12u1	ii 
systemd	252.31-1~deb12u1	ii 
`

const sampleUbuntu2404DpkgQuery = `apt	2.7.14build2	ii 
caddy	2.8.4	ii 
containerd.io	1.7.24-1	ii 
docker-ce	5:27.3.1-1~ubuntu.24.04~noble	ii 
libc6:amd64	2.39-0ubuntu8.3	ii 
libssl3t64:amd64	3.0.13-0ubuntu3.4	ii 
mariadb-server	1:10.11.8-0ubuntu0.24.04.1	ii 
mongodb-org	7.0.14	ii 
openssh-server	1:9.6p1-3ubuntu13.5	ii 
openssl	3.0.13-0ubuntu3.4	ii 
postgresql-16	16.4-1.pgdg24.04+1	ii 
postgresql-client-16	16.4-1.pgdg24.04+1	ii 
redis-server	5:7.0.15-1build2	ii 
sudo	1.9.15p5-3ubuntu5	ii 
systemd	255.4-1ubuntu8.4	ii 
`

const sampleAlpine322ApkList = `WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.22/main: No such file or directory
apk-tools-2.14.9-r2 x86_64 {apk-tools} (GPL-2.0-only) [installed]
busybox-1.37.0-r18 x86_64 {busybox} (GPL-2.0-only) [installed]
caddy-2.9.1-r0 x86_64 {caddy} (Apache-2.0) [installed]
containerd-2.0.4-r0 x86_64 {containerd} (Apache-2.0) [installed]
docker-28.0.4-r0 x86_64 {docker} (Apache-2.0) [installed]
haproxy-3.1.5-r0 x86_64 {haproxy} (GPL-2.0-or-later) [installed]
libssl3-3.3.3-r0 x86_64 {openssl} (Apache-2.0) [installed]
musl-1.2.5-r9 x86_64 {musl} (MIT) [installed]
nginx-1.26.3-r0 x86_64 {nginx} (BSD-2-Clause) [installed]
openssh-server-9.9_p2-r0 x86_64 {openssh} (BSD-2-Clause) [installed]
openssl-3.3.3-r0 x86_64 {openssl} (Apache-2.0) [installed]
postgresql16-16.8-r0 x86_64 {postgresql16} (PostgreSQL) [installed]
postgresql16-client-16.8-r0 x86_64 {postgresql16} (PostgreSQL) [installed]
redis-7.4.2-r0 x86_64 {redis} (BSD-3-Clause) [installed]
sudo-1.9.16_p2-r0 x86_64 {sudo} (ISC) [installed]
`

func TestParseWatchedPackagesDebianUbuntuAlpine(t *testing.T) {
	// Debian 12: filters out rc (redis-server) and postgresql-15-postgis-3, keeps libc6, libssl3, postgresql-15, etc.
	deb := parseDpkgQueryWatchedPackages(sampleDebian12DpkgQuery)
	debMap := map[string]string{}
	for _, p := range deb {
		debMap[p.Name] = p.Version
	}
	for _, want := range []string{"libc6:amd64", "libssl3:amd64", "nginx", "openssh-server", "openssl", "postgresql-15", "sudo", "systemd"} {
		if debMap[want] == "" {
			t.Fatalf("debian 12 missing watched pkg %q: got %+v", want, debMap)
		}
	}
	if _, ok := debMap["redis-server"]; ok {
		t.Fatalf("debian 12 must skip rc (deinstalled) redis-server")
	}
	if _, ok := debMap["postgresql-15-postgis-3"]; ok {
		t.Fatalf("debian 12 must not match postgresql-15-postgis-3")
	}

	// Ubuntu 24.04: includes libssl3t64, postgresql-16, docker-ce, containerd.io, mongodb-org, caddy.
	ubu := parseDpkgQueryWatchedPackages(sampleUbuntu2404DpkgQuery)
	ubuMap := map[string]string{}
	for _, p := range ubu {
		ubuMap[p.Name] = p.Version
	}
	for _, want := range []string{"libssl3t64:amd64", "postgresql-16", "docker-ce", "containerd.io", "mongodb-org", "caddy", "mariadb-server", "redis-server"} {
		if ubuMap[want] == "" {
			t.Fatalf("ubuntu 24.04 missing watched pkg %q: got %+v", want, ubuMap)
		}
	}
	if _, ok := ubuMap["postgresql-client-16"]; ok {
		t.Fatalf("ubuntu 24.04 must not match postgresql-client-16")
	}

	// Alpine 3.22: skips WARNING line and postgresql16-client, keeps musl, libssl3, postgresql16, openssh-server, docker, redis.
	alp := parseAPKInstalledWatchedPackages(sampleAlpine322ApkList)
	alpMap := map[string]string{}
	for _, p := range alp {
		alpMap[p.Name] = p.Version
	}
	for _, want := range []string{"musl", "libssl3", "openssl", "openssh-server", "postgresql16", "docker", "containerd", "nginx", "caddy", "haproxy", "redis", "sudo"} {
		if alpMap[want] == "" {
			t.Fatalf("alpine 3.22 missing watched pkg %q: got %+v", want, alpMap)
		}
	}
	if alpMap["openssh-server"] != "9.9_p2-r0" || alpMap["postgresql16"] != "16.8-r0" {
		t.Fatalf("unexpected alpine parsed versions: %+v", alpMap)
	}
	if _, ok := alpMap["postgresql16-client"]; ok {
		t.Fatalf("alpine 3.22 must not match postgresql16-client")
	}
}

func TestWatchedPackagesRetainCandidatesAfterUpdatesTruncationAndThirdPartyNotSecurity(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var simBuf strings.Builder
	// Emit 520 dummy upgradable packages BEFORE watched packages so Patches.Updates gets truncated at 500.
	for i := 0; i < 520; i++ {
		fmt.Fprintf(&simBuf, "Inst dummy-pkg-%03d [1.0] (1.1 Ubuntu:24.04/noble-updates [amd64])\n", i)
	}
	simBuf.WriteString("Inst openssh-server [1:9.6p1-3ubuntu13.5] (1:9.6p1-3ubuntu13.8 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n")
	simBuf.WriteString("Inst nginx [1.24.0-2ubuntu7] (1.24.0-2ubuntu7.1 Ubuntu:24.04/noble-updates [amd64])\n")
	simBuf.WriteString("Inst docker-ce [5:27.3.1-1~ubuntu.24.04~noble] (5:27.4.0-1~ubuntu.24.04~noble Docker:noble [amd64])\n")
	// Third-party repo whose archive name ends in "-security" MUST STILL have Security=false!
	simBuf.WriteString("Inst postgresql-16 [16.4-1.pgdg24.04+1] (16.8-1.pgdg24.04+1 apt.postgresql.org:noble-pgdg/noble-security [amd64])\n")

	stateDir := "/var/lib/mui-agent-helper/health"
	aptLists := stateDir + "/apt-lists"
	aptCache := stateDir + "/apt-cache"
	simCmd := fmt.Sprintf("/usr/bin/apt-get -o Dir::State::Lists=%s -o Dir::Cache=%s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s dist-upgrade", aptLists, aptCache)

	env := &fakeHealthEnv{
		stateDir: stateDir,
		now:      now,
		bins: map[string]string{
			"apt-get":    "/usr/bin/apt-get",
			"dpkg-query": "/usr/bin/dpkg-query",
		},
		dirs: map[string][]string{
			aptLists: {"archive.ubuntu.com_ubuntu_dists_noble_InRelease"},
		},
		files: map[string]string{
			"/etc/os-release":                   "ID=ubuntu\nVERSION_ID=24.04\n",
			stateDir + "/apt-index-refreshed-at": now.Add(-1 * time.Hour).Format(time.RFC3339) + "\n",
		},
		runs: map[string]struct{ out string; err error }{
			simCmd: {out: simBuf.String()},
			"/usr/bin/dpkg-query -W -f=${Package}\t${Version}\t${db:Status-Abbrev}\n": {
				out: "openssh-server\t1:9.6p1-3ubuntu13.5\tii \nnginx\t1.24.0-2ubuntu7\tii \ndocker-ce\t5:27.3.1-1~ubuntu.24.04~noble\tii \npostgresql-16\t16.4-1.pgdg24.04+1\tii \n",
			},
		},
	}

	facts := &shared.HealthFacts{OSFamily: "ubuntu", Errors: map[string]string{}}
	recordErr := func(k string, e error) {
		if e != nil {
			facts.Errors[k] = e.Error()
		}
	}
	simUpdates := collectPatchFactsWithOptions(context.Background(), env, facts, nil, recordErr)
	if !facts.Patches.UpdatesTruncated {
		t.Fatalf("expected Patches.UpdatesTruncated=true for >500 updates")
	}

	collectAppsFacts(context.Background(), env, facts, nil, simUpdates, recordErr)
	byName := map[string]shared.HealthPackageVersion{}
	for _, p := range facts.Apps.Packages {
		byName[p.Name] = p
	}
	if p := byName["openssh-server"]; p.Candidate != "1:9.6p1-3ubuntu13.8" || !p.CandidateSecurity || p.Origin != shared.PackageOriginDistro {
		t.Fatalf("openssh-server unexpected: %+v", p)
	}
	if p := byName["nginx"]; p.Candidate != "1.24.0-2ubuntu7.1" || p.CandidateSecurity || p.Origin != shared.PackageOriginDistro {
		t.Fatalf("nginx unexpected (must survive Updates truncation): %+v", p)
	}
	if p := byName["docker-ce"]; p.Candidate != "5:27.4.0-1~ubuntu.24.04~noble" || p.CandidateSecurity || p.Origin != shared.PackageOriginThirdParty {
		t.Fatalf("docker-ce third-party unexpected: %+v", p)
	}
	if p := byName["postgresql-16"]; p.Candidate != "16.8-1.pgdg24.04+1" || p.CandidateSecurity || p.Origin != shared.PackageOriginThirdParty {
		t.Fatalf("postgresql-16 third-party must have CandidateSecurity=false even with -security archive: %+v", p)
	}
}

func TestCollectUnmanagedListenersUsrmergeDeletedContainerPanelAndNeverExecutesTarget(t *testing.T) {
	env := &fakeHealthEnv{
		bins: map[string]string{
			"dpkg": "/usr/bin/dpkg",
		},
		selfExe: "/usr/local/bin/mui-agent",
		links: map[string]string{
			"/proc/101/exe": "/bin/nginx",                    // usrmerge: dpkg owns /usr/bin/nginx
			"/proc/102/exe": "/tmp/backdoor (deleted)",       // unmanaged + deleted!
			"/proc/103/exe": "/usr/local/bin/custom-daemon",  // unmanaged
			"/proc/104/exe": "/usr/bin/docker-proxy",         // inside container cgroup
			"/proc/105/exe": "/usr/local/bin/sing-box",       // panel-managed
		},
		files: map[string]string{
			"/proc/101/cgroup": "0::/system.slice/nginx.service\n",
			"/proc/102/cgroup": "0::/user.slice/user-0.slice\n",
			"/proc/103/cgroup": "0::/system.slice/custom.service\n",
			"/proc/104/cgroup": "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n",
			"/proc/105/cgroup": "0::/system.slice/mui-sing-box.service\n",
		},
		runs: map[string]struct{ out string; err error }{
			"/usr/bin/dpkg -S /bin/nginx /usr/bin/nginx /tmp/backdoor /usr/local/bin/custom-daemon": {
				out: strings.Join([]string{
					"dpkg-query: no path found matching pattern /bin/nginx",
					"nginx-core: /usr/bin/nginx",
					"dpkg-query: no path found matching pattern /tmp/backdoor",
					"dpkg-query: no path found matching pattern /usr/local/bin/custom-daemon",
				}, "\n"),
				err: errors.New("exit status 1"),
			},
		},
	}

	facts := &shared.HealthFacts{
		OSFamily: "ubuntu",
		Exposure: &shared.HealthExposureFacts{
			ListenersChecked: true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 80, Process: "nginx", PID: 101},
				{Proto: "tcp", Address: "0.0.0.0", Port: 4444, Process: "backdoor", PID: 102},
				{Proto: "tcp", Address: "0.0.0.0", Port: 9090, Process: "custom-daemon", PID: 103},
				{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres", PID: 104},
				{Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "sing-box", PID: 105},
			},
		},
		Errors: map[string]string{},
	}
	apps := &shared.HealthAppsFacts{}
	collectUnmanagedListeners(context.Background(), env, facts, apps, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})

	byProc := map[string]shared.HealthListenerProcess{}
	for _, l := range apps.Listeners {
		byProc[l.Process] = l
	}
	if got := byProc["nginx"]; got.Owner != shared.ListenerOwnerPackage || got.Package != "nginx-core" || got.Deleted {
		t.Fatalf("usrmerge nginx should belong to nginx-core: %+v", got)
	}
	if got := byProc["backdoor"]; got.Owner != shared.ListenerOwnerNone || !got.Deleted || got.Path != "/tmp/backdoor" {
		t.Fatalf("deleted unmanaged backdoor unexpected: %+v", got)
	}
	if got := byProc["custom-daemon"]; got.Owner != shared.ListenerOwnerNone || got.Deleted || got.Path != "/usr/local/bin/custom-daemon" {
		t.Fatalf("unmanaged custom-daemon unexpected: %+v", got)
	}
	if got := byProc["postgres"]; got.Owner != shared.ListenerOwnerContainer {
		t.Fatalf("docker cgroup process should have owner=container: %+v", got)
	}
	if got := byProc["sing-box"]; got.Owner != shared.ListenerOwnerPanel {
		t.Fatalf("sing-box should have owner=panel: %+v", got)
	}

	// HARD SECURITY ASSERTION: inspected target binaries MUST NEVER be executed!
	forbidden := map[string]bool{
		"/bin/nginx":                   true,
		"/usr/bin/nginx":               true,
		"/tmp/backdoor":                true,
		"/usr/local/bin/custom-daemon": true,
		"/usr/bin/docker-proxy":        true,
		"/usr/local/bin/sing-box":      true,
	}
	for _, call := range env.runCalls {
		if forbidden[call.Name] {
			t.Fatalf("SECURITY VIOLATION: inspected binary %q was executed!", call.Name)
		}
	}
}

func TestCollectUnmanagedListenersDpkgTimeoutIsUnknownNotNone(t *testing.T) {
	env := &fakeHealthEnv{
		bins: map[string]string{"dpkg": "/usr/bin/dpkg"},
		links: map[string]string{
			"/proc/201/exe": "/usr/local/bin/mystery",
		},
		files: map[string]string{
			"/proc/201/cgroup": "0::/system.slice/mystery.service\n",
		},
		runs: map[string]struct{ out string; err error }{
			"/usr/bin/dpkg -S /usr/local/bin/mystery": {
				err: fmt.Errorf("命令 /usr/bin/dpkg 执行超时（5s）: %w", context.DeadlineExceeded),
			},
		},
	}

	facts := &shared.HealthFacts{
		OSFamily: "debian",
		Exposure: &shared.HealthExposureFacts{
			ListenersChecked: true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "mystery", PID: 201},
			},
		},
		Errors: map[string]string{},
	}
	apps := &shared.HealthAppsFacts{}
	collectUnmanagedListeners(context.Background(), env, facts, apps, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})
	if len(apps.Listeners) != 1 || apps.Listeners[0].Owner != shared.ListenerOwnerUnknown {
		t.Fatalf("dpkg -S timeout must mark owner=unknown (not none), got %+v", apps.Listeners)
	}
	if env.runCalls[0].Timeout != healthPkgOwnerTimeout {
		t.Fatalf("expected 5s timeout for dpkg -S, got %v", env.runCalls[0].Timeout)
	}
}

func TestIsContainerCgroupStrictMatching(t *testing.T) {
	const cid = "4f8c9a12b3e4567890abcdef1234567890abcdef1234567890abcdef12345678"

	positiveCases := []struct {
		name    string
		content string
	}{
		{
			name:    "cgroup v2 docker systemd scope",
			content: "0::/system.slice/docker-" + cid + ".scope\n",
		},
		{
			name:    "cgroup v2 docker cgroupfs",
			content: "0::/docker/" + cid + "\n",
		},
		{
			name:    "cgroup v1 docker cgroupfs",
			content: "12:pids:/docker/" + cid + "\n11:memory:/docker/" + cid + "\n1:name=systemd:/docker/" + cid + "\n",
		},
		{
			name:    "cgroup v1 docker systemd scope",
			content: "11:devices:/system.slice/docker-" + cid + ".scope\n1:name=systemd:/system.slice/docker-" + cid + ".scope\n",
		},
		{
			name:    "cgroup v2 containerd CRI scope",
			content: "0::/system.slice/cri-containerd-" + cid + ".scope\n",
		},
		{
			name:    "cgroup v2 kubernetes systemd cri-containerd",
			content: "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_90ab_cdef_1234_567890abcdef.slice/cri-containerd-" + cid + ".scope\n",
		},
		{
			name:    "cgroup v1 kubernetes cgroupfs kubepods",
			content: "12:pids:/kubepods/burstable/pod12345678-90ab-cdef-1234-567890abcdef/" + cid + "\n11:cpu,cpuacct:/kubepods/burstable/pod12345678-90ab-cdef-1234-567890abcdef/" + cid + "\n",
		},
		{
			name:    "cgroup v2 kubernetes cgroupfs kubepods",
			content: "0::/kubepods/besteffort/pod99887766/" + cid + "\n",
		},
		{
			name:    "cgroup v2 podman rootful scope",
			content: "0::/machine.slice/libpod-" + cid + ".scope\n",
		},
		{
			name:    "cgroup v2 podman rootless scope with container leaf",
			content: "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-" + cid + ".scope/container\n",
		},
		{
			name:    "cgroup v1 podman cgroupfs",
			content: "10:memory:/libpod_parent/libpod-" + cid + "\n",
		},
	}
	for _, tc := range positiveCases {
		t.Run("container/"+tc.name, func(t *testing.T) {
			if !isContainerCgroup(tc.content) {
				t.Fatalf("expected %s to match as container cgroup, content=%q", tc.name, tc.content)
			}
		})
	}

	negativeCases := []struct {
		name    string
		content string
	}{
		{
			name:    "host docker.service cgroup v2",
			content: "0::/system.slice/docker.service\n",
		},
		{
			name:    "host containerd.service cgroup v2",
			content: "0::/system.slice/containerd.service\n",
		},
		{
			name:    "attacker docker-update.service cgroup v2",
			content: "0::/system.slice/docker-update.service\n",
		},
		{
			name:    "attacker docker-update.service cgroup v1",
			content: "12:pids:/system.slice/docker-update.service\n1:name=systemd:/system.slice/docker-update.service\n",
		},
		{
			name:    "host libpod service lookalike",
			content: "0::/system.slice/libpod-helper.service\n",
		},
		{
			name:    "short non-64-hex docker scope",
			content: "0::/system.slice/docker-0123456789abcdef.scope\n",
		},
		{
			name:    "kubepods parent slice without container id",
			content: "0::/kubepods.slice/kubepods-burstable.slice\n",
		},
		{
			name:    "kubepods non-hex trailing segment",
			content: "0::/kubepods/burstable/pod1234/backdoor.service\n",
		},
		{
			name:    "docker path with non-hex name",
			content: "0::/docker/not-a-real-container-id\n",
		},
	}
	for _, tc := range negativeCases {
		t.Run("host/"+tc.name, func(t *testing.T) {
			if isContainerCgroup(tc.content) {
				t.Fatalf("expected %s NOT to match as container cgroup, content=%q", tc.name, tc.content)
			}
		})
	}
}

func TestCollectUnmanagedListenersCatchesBackdoorInDockerUpdateService(t *testing.T) {
	env := &fakeHealthEnv{
		bins: map[string]string{
			"dpkg": "/usr/bin/dpkg",
		},
		links: map[string]string{
			"/proc/301/exe": "/usr/bin/docker-proxy",
			"/proc/302/exe": "/usr/local/bin/docker-update-backdoor",
		},
		files: map[string]string{
			"/proc/301/cgroup": "0::/system.slice/docker.service\n",
			"/proc/302/cgroup": "0::/system.slice/docker-update.service\n",
		},
		runs: map[string]struct{ out string; err error }{
			"/usr/bin/dpkg -S /usr/bin/docker-proxy /bin/docker-proxy /usr/local/bin/docker-update-backdoor": {
				out: strings.Join([]string{
					"docker-ce: /usr/bin/docker-proxy",
					"dpkg-query: no path found matching pattern /bin/docker-proxy",
					"dpkg-query: no path found matching pattern /usr/local/bin/docker-update-backdoor",
				}, "\n"),
				err: errors.New("exit status 1"),
			},
		},
	}

	facts := &shared.HealthFacts{
		OSFamily: "ubuntu",
		Exposure: &shared.HealthExposureFacts{
			ListenersChecked: true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "docker-proxy", PID: 301},
				{Proto: "tcp", Address: "0.0.0.0", Port: 31337, Process: "docker-update", PID: 302},
			},
		},
		Errors: map[string]string{},
	}
	apps := &shared.HealthAppsFacts{}
	collectUnmanagedListeners(context.Background(), env, facts, apps, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})

	byProc := map[string]shared.HealthListenerProcess{}
	for _, l := range apps.Listeners {
		byProc[l.Process] = l
	}
	if got := byProc["docker-proxy"]; got.Owner != shared.ListenerOwnerPackage || got.Package != "docker-ce" {
		t.Fatalf("docker-proxy under docker.service should fall through to dpkg-owned docker-ce: %+v", got)
	}
	if got := byProc["docker-update"]; got.Owner != shared.ListenerOwnerNone || got.Path != "/usr/local/bin/docker-update-backdoor" {
		t.Fatalf("backdoor under docker-update.service MUST be reported as owner=none, got: %+v", got)
	}
}

func TestSelectNonLoopbackAddrFromInterfaces(t *testing.T) {
	ifaces := []localIfaceAddrs{
		{
			Name:  "lo",
			Flags: net.FlagUp | net.FlagLoopback,
			Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		},
		{
			Name:  "eth1",
			Flags: 0, // down
			Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2001:db8::1")},
		},
		{
			Name:  "docker0",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("172.17.0.1"), netip.MustParseAddr("fd00:dead::1")},
		},
		{
			Name:  "eth0",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{
				netip.MustParseAddr("169.254.1.2"),
				netip.MustParseAddr("::ffff:192.168.10.5"), // 4-in-6 form as returned by net.IP
				netip.MustParseAddr("fe80::1"),
				netip.MustParseAddr("fd12:3456::10"),
				netip.MustParseAddr("2001:db8:1::20"),
			},
		},
	}
	if got := selectNonLoopbackAddrFromInterfaces(ifaces, false); got != "192.168.10.5" {
		t.Fatalf("IPv4 selection: want 192.168.10.5 (prefer primary eth0 over docker0), got %q", got)
	}
	if got := selectNonLoopbackAddrFromInterfaces(ifaces, true); got != "2001:db8:1::20" {
		t.Fatalf("IPv6 selection: want 2001:db8:1::20 (prefer global over ULA and skip fe80/4in6), got %q", got)
	}

	// Loopback + link-local only -> empty string.
	onlyLocal := []localIfaceAddrs{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}},
		{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("169.254.1.2"), netip.MustParseAddr("fe80::1")}},
	}
	if got := selectNonLoopbackAddrFromInterfaces(onlyLocal, false); got != "" {
		t.Fatalf("IPv4 loopback/link-local only: want empty, got %q", got)
	}
	if got := selectNonLoopbackAddrFromInterfaces(onlyLocal, true); got != "" {
		t.Fatalf("IPv6 loopback/link-local only: want empty, got %q", got)
	}
}

func TestProbeRedisTCPResponsesAndOnlySendsPing(t *testing.T) {
	startFakeRedis := func(t *testing.T, reply string) (int, func() string) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("loopback TCP listen unavailable in sandbox: %v", err)
		}
		var mu sync.Mutex
		var received string
		go func() {
			defer ln.Close()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 128)
			n, _ := conn.Read(buf)
			mu.Lock()
			received = string(buf[:n])
			mu.Unlock()
			if reply != "" {
				_, _ = io.WriteString(conn, reply)
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port, func() string {
			mu.Lock()
			defer mu.Unlock()
			return received
		}
	}

	// 1. +PONG -> noauth
	portPong, gotPong := startFakeRedis(t, "+PONG\r\n")
	if res := probeRedisTCPFrom(context.Background(), "127.0.0.1", "127.0.0.1", portPong); res != shared.RedisAuthNone {
		t.Fatalf("+PONG: want %s, got %s", shared.RedisAuthNone, res)
	}
	if req := gotPong(); req != "PING\r\n" {
		t.Fatalf("+PONG server received %q, want exact %q", req, "PING\\r\\n")
	}

	// 2. -DENIED -> protected
	portDenied, gotDenied := startFakeRedis(t, "-DENIED Redis is running in protected mode because protected mode is enabled.\r\n")
	if res := probeRedisTCPFrom(context.Background(), "127.0.0.1", "127.0.0.1", portDenied); res != shared.RedisAuthProtected {
		t.Fatalf("-DENIED: want %s, got %s", shared.RedisAuthProtected, res)
	}
	if req := gotDenied(); req != "PING\r\n" {
		t.Fatalf("-DENIED server received %q, want exact %q", req, "PING\\r\\n")
	}

	// 3. -NOAUTH -> auth_required
	portNoAuth, gotNoAuth := startFakeRedis(t, "-NOAUTH Authentication required.\r\n")
	if res := probeRedisTCPFrom(context.Background(), "127.0.0.1", "127.0.0.1", portNoAuth); res != shared.RedisAuthRequired {
		t.Fatalf("-NOAUTH: want %s, got %s", shared.RedisAuthRequired, res)
	}
	if req := gotNoAuth(); req != "PING\r\n" {
		t.Fatalf("-NOAUTH server received %q, want exact %q", req, "PING\\r\\n")
	}

	// 4. Immediate close without reply -> unknown
	portSilent, gotSilent := startFakeRedis(t, "")
	if res := probeRedisTCPFrom(context.Background(), "127.0.0.1", "127.0.0.1", portSilent); res != shared.RedisAuthUnknown {
		t.Fatalf("empty reply: want %s, got %s", shared.RedisAuthUnknown, res)
	}
	if req := gotSilent(); req != "PING\r\n" {
		t.Fatalf("silent server received %q, want exact %q", req, "PING\\r\\n")
	}
}

func TestCollectRedisProbesDualSourceAndProtectedMode(t *testing.T) {
	// Helper: start a local TCP fake Redis server accepting multiple connections,
	// recording every received payload so we can assert EVERY connection sent ONLY "PING\r\n".
	startMultiFakeRedis := func(t *testing.T, network, addr string, respond func(remoteIP net.IP) string) (int, func() []string, func()) {
		t.Helper()
		ln, err := net.Listen(network, addr)
		if err != nil {
			t.Skipf("TCP listen %s %s unavailable: %v", network, addr, err)
		}
		var mu sync.Mutex
		var reqs []string
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				func(c net.Conn) {
					defer c.Close()
					_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
					buf := make([]byte, 128)
					n, _ := c.Read(buf)
					mu.Lock()
					reqs = append(reqs, string(buf[:n]))
					mu.Unlock()
					var ip net.IP
					if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
						ip = ta.IP
					}
					if reply := respond(ip); reply != "" {
						_, _ = io.WriteString(c, reply)
					}
				}(conn)
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port, func() []string {
				mu.Lock()
				defer mu.Unlock()
				cp := make([]string, len(reqs))
				copy(cp, reqs)
				return cp
			}, func() {
				_ = ln.Close()
				<-done
			}
	}

	// 1. Deterministic dual-probe test using injectable nonLoopbackAddr (no reliance on host NICs):
	//    loopback -> +PONG, external -> -DENIED, verifying real TCP PING on both connections.
	t.Run("protected mode via injected non-loopback addr", func(t *testing.T) {
		loopPort, loopReqs, stopLoop := startMultiFakeRedis(t, "tcp4", "127.0.0.1:0", func(net.IP) string {
			return "+PONG\r\n"
		})
		defer stopLoop()
		extPort, extReqs, stopExt := startMultiFakeRedis(t, "tcp4", "127.0.0.1:0", func(net.IP) string {
			return "-DENIED Redis is running in protected mode\r\n"
		})
		defer stopExt()

		var calls []string
		env := &fakeHealthEnv{
			nonLoopbackAddr: func(ipv6 bool) string {
				if ipv6 {
					return ""
				}
				return "198.51.100.10"
			},
			probeRedis: func(ctx context.Context, localAddr, targetAddr string, port int) string {
				calls = append(calls, fmt.Sprintf("%s->%s:%d", localAddr, targetAddr, port))
				if isLoopbackAddrString(localAddr) {
					return probeRedisTCPFrom(ctx, "127.0.0.1", "127.0.0.1", loopPort)
				}
				return probeRedisTCPFrom(ctx, "127.0.0.1", "127.0.0.1", extPort)
			},
		}

		probes := collectRedisProbes(context.Background(), env, []shared.IDSListenPort{
			{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"},
		}, nil)
		if len(probes) != 1 {
			t.Fatalf("expected 1 probe, got %+v", probes)
		}
		p := probes[0]
		if p.LoopbackResult != shared.RedisAuthNone || p.ExternalResult != shared.RedisAuthProtected || p.ExternalAddr != "198.51.100.10" {
			t.Fatalf("unexpected protected-mode dual probe: %+v", p)
		}
		if len(calls) != 2 || calls[0] != "127.0.0.1->127.0.0.1:6379" || calls[1] != "198.51.100.10->198.51.100.10:6379" {
			t.Fatalf("unexpected probe dial sequence: %v", calls)
		}
		for _, r := range append(loopReqs(), extReqs()...) {
			if r != "PING\r\n" {
				t.Fatalf("connection received %q, want exact PING\\r\\n", r)
			}
		}
	})

	// 2. Both loopback and external return +PONG -> both noauth.
	t.Run("both probes return PONG", func(t *testing.T) {
		pongPort, pongReqs, stopPong := startMultiFakeRedis(t, "tcp4", "127.0.0.1:0", func(net.IP) string {
			return "+PONG\r\n"
		})
		defer stopPong()

		env := &fakeHealthEnv{
			nonLoopbackAddr: func(ipv6 bool) string { return "198.51.100.20" },
			probeRedis: func(ctx context.Context, localAddr, targetAddr string, port int) string {
				return probeRedisTCPFrom(ctx, "127.0.0.1", "127.0.0.1", pongPort)
			},
		}
		probes := collectRedisProbes(context.Background(), env, []shared.IDSListenPort{
			{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"},
		}, nil)
		if len(probes) != 1 || probes[0].LoopbackResult != shared.RedisAuthNone || probes[0].ExternalResult != shared.RedisAuthNone {
			t.Fatalf("expected both noauth, got %+v", probes)
		}
		reqs := pongReqs()
		if len(reqs) != 2 {
			t.Fatalf("expected 2 TCP PING connections, got %d", len(reqs))
		}
		for _, r := range reqs {
			if r != "PING\r\n" {
				t.Fatalf("connection received %q, want exact PING\\r\\n", r)
			}
		}
	})

	// 3. No non-loopback address available -> ExternalResult is unknown (IPv4 and IPv6).
	t.Run("no non-loopback addr yields external unknown", func(t *testing.T) {
		env := &fakeHealthEnv{
			nonLoopbackAddr: func(ipv6 bool) string { return "" },
			probeRedis: func(ctx context.Context, localAddr, targetAddr string, port int) string {
				if isLoopbackAddrString(localAddr) {
					return shared.RedisAuthNone
				}
				t.Fatalf("external probe must not be called when nonLoopbackAddr is empty: %s->%s", localAddr, targetAddr)
				return shared.RedisAuthUnknown
			},
		}
		probes := collectRedisProbes(context.Background(), env, []shared.IDSListenPort{
			{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"},
			{Proto: "tcp", Address: "::", Port: 6379, Process: "redis-server"},
		}, nil)
		if len(probes) != 2 {
			t.Fatalf("expected 2 probes, got %+v", probes)
		}
		for _, p := range probes {
			if p.LoopbackResult != shared.RedisAuthNone || p.ExternalResult != shared.RedisAuthUnknown || p.ExternalAddr != "" {
				t.Fatalf("expected loopback=noauth external=unknown when no non-loopback addr, got %+v", p)
			}
		}
	})

	// 4. Specific non-loopback IP and loopback-only listener & Docker published port.
	t.Run("specific IP, loopback-only, and Docker host port", func(t *testing.T) {
		var calls []string
		env := &fakeHealthEnv{
			nonLoopbackAddr: func(ipv6 bool) string {
				if ipv6 {
					return "2001:db8::9"
				}
				return "198.51.100.9"
			},
			probeRedis: func(ctx context.Context, localAddr, targetAddr string, port int) string {
				calls = append(calls, fmt.Sprintf("%s->%s:%d", localAddr, targetAddr, port))
				if isLoopbackAddrString(localAddr) {
					return shared.RedisAuthNone
				}
				return shared.RedisAuthProtected
			},
		}
		docker := &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:  "redis-cache",
				Image: "redis:7",
				Ports: []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 6380, ContainerPort: 6379, Proto: "tcp"}},
			}},
		}
		probes := collectRedisProbes(context.Background(), env, []shared.IDSListenPort{
			{Proto: "tcp", Address: "127.0.0.1", Port: 6379, Process: "redis-server"},
			{Proto: "tcp", Address: "10.20.30.40", Port: 6381, Process: "redis-server"},
		}, docker)
		if len(probes) != 3 {
			t.Fatalf("expected 3 probes, got %+v", probes)
		}
		// Docker 0.0.0.0:6380 -> dual probe
		if probes[0].ContainerName != "redis-cache" || probes[0].LoopbackResult != shared.RedisAuthNone || probes[0].ExternalResult != shared.RedisAuthProtected || probes[0].ExternalAddr != "198.51.100.9" {
			t.Fatalf("docker probe unexpected: %+v", probes[0])
		}
		// Loopback 127.0.0.1:6379 -> loopback only
		if probes[1].LoopbackResult != shared.RedisAuthNone || probes[1].ExternalResult != "" {
			t.Fatalf("loopback-only probe unexpected: %+v", probes[1])
		}
		// Specific IP 10.20.30.40:6381 -> external only
		if probes[2].LoopbackResult != "" || probes[2].ExternalResult != shared.RedisAuthProtected || probes[2].ExternalAddr != "10.20.30.40" {
			t.Fatalf("specific-IP probe unexpected: %+v", probes[2])
		}
	})

	// 5. Real source-IP distinguishing TCP server on 0.0.0.0 when host has a usable non-loopback IPv4:
	//    verifies actual net.Dialer.LocalAddr binding delivers a non-loopback RemoteAddr to the peer.
	t.Run("real TCP server distinguishes loopback vs non-loopback RemoteAddr", func(t *testing.T) {
		hostIP := selectLocalNonLoopbackAddr(false)
		if hostIP == "" {
			t.Skip("host has no non-loopback IPv4 interface; covered by injected non-loopback test")
		}
		port, getReqs, stop := startMultiFakeRedis(t, "tcp4", "0.0.0.0:0", func(remoteIP net.IP) string {
			if remoteIP != nil && remoteIP.IsLoopback() {
				return "+PONG\r\n"
			}
			return "-DENIED Redis is running in protected mode\r\n"
		})
		defer stop()

		// Confirm self-dial to hostIP works in this network environment before asserting.
		probeRes := probeRedisTCPFrom(context.Background(), hostIP, hostIP, port)
		if probeRes == shared.RedisAuthUnknown {
			t.Skipf("host network blocked self-dial to %s:%d; covered by injected non-loopback test", hostIP, port)
		}
		if probeRes != shared.RedisAuthProtected {
			t.Fatalf("expected non-loopback self-dial from %s to get protected (-DENIED), got %s", hostIP, probeRes)
		}

		env := &fakeHealthEnv{
			nonLoopbackAddr: func(ipv6 bool) string {
				if ipv6 {
					return ""
				}
				return hostIP
			},
			// Nil probeRedis -> uses real probeRedisTCPFrom!
		}
		probes := collectRedisProbes(context.Background(), env, []shared.IDSListenPort{
			{Proto: "tcp", Address: "0.0.0.0", Port: port, Process: "redis-server"},
		}, nil)
		if len(probes) != 1 || probes[0].LoopbackResult != shared.RedisAuthNone || probes[0].ExternalResult != shared.RedisAuthProtected {
			t.Fatalf("real source-IP dual probe unexpected: %+v", probes)
		}
		for _, r := range getReqs() {
			if r != "PING\r\n" {
				t.Fatalf("real TCP server received %q, want exact PING\\r\\n", r)
			}
		}
	})
}

func TestTrimHealthUploadPhaseB2OrderAndCap(t *testing.T) {
	makeLargeMounts := func(n int) []shared.HealthDockerMount {
		mounts := make([]shared.HealthDockerMount, n)
		for i := 0; i < n; i++ {
			mounts[i] = shared.HealthDockerMount{
				Source:      fmt.Sprintf("/var/lib/data/very-long-mount-source-directory-path-number-%03d/%s", i, strings.Repeat("a", 120)),
				Destination: fmt.Sprintf("/container/data/very-long-mount-destination-directory-path-%03d/%s", i, strings.Repeat("b", 120)),
				RW:          true,
				Type:        "bind",
			}
		}
		return mounts
	}

	// Case 1: Trimming mounts alone brings payload under 256 KiB -> containers & listeners stay intact!
	containers1 := make([]shared.HealthDockerContainer, 15)
	for i := range containers1 {
		containers1[i] = shared.HealthDockerContainer{
			ID:     fmt.Sprintf("%012x", i+1),
			Name:   fmt.Sprintf("app-%02d", i),
			Image:  "nginx:1.27",
			Mounts: makeLargeMounts(50),
		}
	}
	upload1 := shared.HealthScanUpload{
		JobID: "job-1",
		Facts: shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{DockerPresent: true, TotalContainers: len(containers1), Containers: containers1},
			Apps: &shared.HealthAppsFacts{
				ListenersChecked: true,
				Listeners:        []shared.HealthListenerProcess{{Path: "/tmp/a", Process: "a", Ports: []int{8080}, Owner: shared.ListenerOwnerNone}},
			},
		},
	}
	rawBefore1, _ := json.Marshal(upload1)
	if len(rawBefore1) <= shared.MaxHealthReportBytes {
		t.Fatalf("test setup error: upload1 should start > 256 KiB, got %d", len(rawBefore1))
	}
	trimHealthUpload(&upload1, shared.MaxHealthReportBytes)
	rawAfter1, _ := json.Marshal(upload1)
	if len(rawAfter1) > shared.MaxHealthReportBytes {
		t.Fatalf("upload1 still > 256 KiB after trim: %d", len(rawAfter1))
	}
	if !upload1.Facts.Docker.Containers[0].MountsTruncated {
		t.Fatalf("expected MountsTruncated=true after step 1")
	}
	if upload1.Facts.Docker.ContainersTruncated || len(upload1.Facts.Docker.Containers) != 15 {
		t.Fatalf("containers should NOT be truncated when mount trim suffices: truncated=%v len=%d", upload1.Facts.Docker.ContainersTruncated, len(upload1.Facts.Docker.Containers))
	}
	if upload1.Facts.Apps.ListenersTruncated {
		t.Fatalf("listeners should NOT be truncated when mount trim suffices")
	}

	// Case 2: Huge containers + huge listeners -> mounts trimmed, then containers trimmed, then listeners trimmed!
	containers2 := make([]shared.HealthDockerContainer, 100)
	for i := range containers2 {
		containers2[i] = shared.HealthDockerContainer{
			ID:           fmt.Sprintf("%064x", i+1),
			Name:         fmt.Sprintf("svc-%03d-%s", i, strings.Repeat("x", 80)),
			Image:        fmt.Sprintf("registry.example.com/org/service-%03d:1.2.3-%s", i, strings.Repeat("y", 180)),
			RepoTags:     []string{strings.Repeat("t", 200), strings.Repeat("u", 200)},
			RepoDigests:  []string{strings.Repeat("d", 200), strings.Repeat("e", 200)},
			Mounts:       makeLargeMounts(20),
			InspectError: strings.Repeat("z", 200),
		}
	}
	listeners2 := make([]shared.HealthListenerProcess, 50)
	for i := range listeners2 {
		listeners2[i] = shared.HealthListenerProcess{
			Path:    fmt.Sprintf("/opt/unmanaged/%03d/%s", i, strings.Repeat("p", 200)),
			Process: fmt.Sprintf("proc-%03d", i),
			Ports:   []int{10000 + i},
			Owner:   shared.ListenerOwnerNone,
		}
	}
	// Use a tight custom maxBytes to guarantee step 3 (listeners) is also exercised cleanly.
	upload2 := shared.HealthScanUpload{
		JobID: "job-2",
		Facts: shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{DockerPresent: true, TotalContainers: len(containers2), Containers: containers2},
			Apps:   &shared.HealthAppsFacts{ListenersChecked: true, Listeners: listeners2},
		},
	}
	trimHealthUpload(&upload2, 4096)
	rawAfter2, _ := json.Marshal(upload2)
	if len(rawAfter2) > 4096 {
		t.Fatalf("upload2 still > cap after trim: %d", len(rawAfter2))
	}
	if !upload2.Facts.Docker.ContainersTruncated {
		t.Fatalf("expected Docker.ContainersTruncated=true")
	}
	if !upload2.Facts.Apps.ListenersTruncated {
		t.Fatalf("expected Apps.ListenersTruncated=true")
	}
}
