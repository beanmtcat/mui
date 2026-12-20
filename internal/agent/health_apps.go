package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	healthMaxWatchedPackages = 64
	healthMaxListenerProcs   = 50
	healthMaxRedisTargets    = 10
	healthPkgOwnerTimeout    = 5 * time.Second
	healthRedisProbeTimeout  = 2 * time.Second
	healthRedisMaxRespBytes  = 64
)

var (
	debWatchedExact = map[string]bool{
		"openssh-server": true,
		"openssl":        true,
		"libssl3":        true,
		"libssl3t64":     true,
		"libc6":          true,
		"sudo":           true,
		"systemd":        true,
		"docker-ce":      true,
		"docker.io":      true,
		"containerd":     true,
		"containerd.io":  true,
		"nginx":          true,
		"apache2":        true,
		"caddy":          true,
		"haproxy":        true,
		"mysql-server":   true,
		"mariadb-server": true,
		"redis-server":   true,
		"mongodb-org":    true,
	}
	debPostgresRe = regexp.MustCompile(`^postgresql-[0-9]+$`)

	apkWatchedExact = map[string]bool{
		"openssh-server": true,
		"openssl":        true,
		"libssl3":        true,
		"musl":           true,
		"sudo":           true,
		"docker":         true,
		"containerd":     true,
		"nginx":          true,
		"apache2":        true,
		"caddy":          true,
		"haproxy":        true,
		"mysql":          true,
		"mariadb":        true,
		"redis":          true,
	}
	apkPostgresRe = regexp.MustCompile(`^postgresql[0-9]+$`)

	// Matches Debian `dpkg -S` not-found messages, e.g.
	// `dpkg-query: no path found matching pattern /usr/local/bin/foo`.
	dpkgNoPathRe = regexp.MustCompile(`no path found matching pattern\s+(\S+)`)
)

func isWatchedDebPackage(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	// Strip multiarch qualifier such as `:amd64` if present.
	if base, _, ok := strings.Cut(n, ":"); ok {
		n = base
	}
	return debWatchedExact[n] || debPostgresRe.MatchString(n)
}

func isWatchedAPKPackage(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return apkWatchedExact[n] || apkPostgresRe.MatchString(n)
}

// parseDpkgQueryWatchedPackages parses `dpkg-query -W -f=${Package}\t${Version}\t${db:Status-Abbrev}\n`
// output in memory, keeping ONLY installed ("ii") packages matching the watched list.
func parseDpkgQueryWatchedPackages(out string) []shared.HealthPackageVersion {
	seen := map[string]bool{}
	var pkgs []shared.HealthPackageVersion
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		name := shared.SanitizeHealthField(parts[0], 128)
		version := shared.SanitizeHealthField(parts[1], 96)
		status := strings.TrimSpace(parts[2])
		if status != "ii" || name == "" || version == "" {
			continue
		}
		if !isWatchedDebPackage(name) {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		pkgs = append(pkgs, shared.HealthPackageVersion{
			Name:    name,
			Version: version,
		})
		if len(pkgs) >= healthMaxWatchedPackages {
			break
		}
	}
	slices.SortFunc(pkgs, func(a, b shared.HealthPackageVersion) int {
		return strings.Compare(a.Name, b.Name)
	})
	return pkgs
}

// splitAPKNameVersion splits an Alpine `<name>-<version>` token (such as
// `openssh-server-9.9_p2-r0` or `postgresql16-16.8-r0`) into (name, version).
func splitAPKNameVersion(token string) (string, string, bool) {
	token = strings.TrimSpace(token)
	for i := 1; i+1 < len(token); i++ {
		if token[i] == '-' && token[i+1] >= '0' && token[i+1] <= '9' {
			return token[:i], token[i+1:], true
		}
	}
	return "", "", false
}

// parseAPKInstalledWatchedPackages parses `apk list --installed` or `apk info -v`
// output in memory and filters to the Alpine watched package list.
func parseAPKInstalledWatchedPackages(out string) []shared.HealthPackageVersion {
	seen := map[string]bool{}
	var pkgs []shared.HealthPackageVersion
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// For `apk list --installed` (multi-field lines), require `[installed]` so
		// warning/header lines are ignored; single-field lines accept `apk info -v`.
		if len(fields) > 1 && !strings.Contains(line, "[installed]") {
			continue
		}
		name, version, ok := splitAPKNameVersion(fields[0])
		if !ok {
			continue
		}
		name = shared.SanitizeHealthField(name, 128)
		version = shared.SanitizeHealthField(version, 96)
		if name == "" || version == "" || !isWatchedAPKPackage(name) || seen[name] {
			continue
		}
		seen[name] = true
		pkgs = append(pkgs, shared.HealthPackageVersion{
			Name:    name,
			Version: version,
		})
		if len(pkgs) >= healthMaxWatchedPackages {
			break
		}
	}
	slices.SortFunc(pkgs, func(a, b shared.HealthPackageVersion) int {
		return strings.Compare(a.Name, b.Name)
	})
	return pkgs
}

func collectAppsFacts(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	allTCPListeners []shared.IDSListenPort,
	simUpdates map[string]parsedSimUpdate,
	recordErr func(string, error),
) {
	apps := &shared.HealthAppsFacts{}
	facts.Apps = apps

	// 1. Watched system packages (single query, filtered in memory, enriched from pre-truncation simulation).
	collectWatchedSystemPackages(ctx, env, facts, apps, simUpdates, recordErr)

	// 2. mui-forward version: mui-forward runs `/usr/local/bin/mui-agent forward`,
	// so when the service unit or ready marker exists its version equals Agent Version.
	if env.StatExists("/etc/systemd/system/mui-forward.service") ||
		env.StatExists("/etc/init.d/mui-forward") ||
		env.StatExists(ForwardReady) {
		apps.ForwardVersion = shared.SanitizeHealthField(Version, 32)
	}

	// 3. Ownership of non-loopback listening processes (read-only, NEVER executes target binaries).
	collectUnmanagedListeners(ctx, env, facts, apps, recordErr)

	// 4. Redis unauthenticated PING probe (host redis-server listeners + Docker redis published ports).
	apps.RedisProbes = collectRedisProbes(ctx, env, allTCPListeners, facts.Docker)
}

func collectWatchedSystemPackages(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	apps *shared.HealthAppsFacts,
	simUpdates map[string]parsedSimUpdate,
	recordErr func(string, error),
) {
	pkgMgr := ""
	if facts.Patches != nil {
		pkgMgr = facts.Patches.PackageManager
	}
	switch {
	case pkgMgr == "apk" || facts.OSFamily == "alpine":
		apkBin, err := env.LookPath("apk")
		if err != nil {
			recordErr("apps_pkgs", fmt.Errorf("未找到 apk 命令: %w", err))
			return
		}
		out, rerr := env.Run(ctx, apkBin, "list", "--installed")
		if rerr != nil {
			recordErr("apps_pkgs", rerr)
			return
		}
		apps.PackagesChecked = true
		apps.Packages = parseAPKInstalledWatchedPackages(out)
	case pkgMgr == "apt" || facts.OSFamily == "debian" || facts.OSFamily == "ubuntu":
		dpkgQueryBin, err := env.LookPath("dpkg-query")
		if err != nil {
			recordErr("apps_pkgs", fmt.Errorf("未找到 dpkg-query 命令: %w", err))
			return
		}
		out, rerr := env.Run(ctx, dpkgQueryBin, "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n")
		if rerr != nil {
			recordErr("apps_pkgs", rerr)
			return
		}
		apps.PackagesChecked = true
		apps.Packages = parseDpkgQueryWatchedPackages(out)
	default:
		if dpkgQueryBin, err := env.LookPath("dpkg-query"); err == nil {
			out, rerr := env.Run(ctx, dpkgQueryBin, "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n")
			if rerr != nil {
				recordErr("apps_pkgs", rerr)
				return
			}
			apps.PackagesChecked = true
			apps.Packages = parseDpkgQueryWatchedPackages(out)
		} else if apkBin, err := env.LookPath("apk"); err == nil {
			out, rerr := env.Run(ctx, apkBin, "list", "--installed")
			if rerr != nil {
				recordErr("apps_pkgs", rerr)
				return
			}
			apps.PackagesChecked = true
			apps.Packages = parseAPKInstalledWatchedPackages(out)
		} else {
			return
		}
	}

	// Merge candidate version, security flag, and origin from Phase B simulation
	// (captured BEFORE the 500-package Updates truncation).
	for i := range apps.Packages {
		p := &apps.Packages[i]
		if sim, ok := lookupSimUpdate(simUpdates, p.Name); ok {
			p.Candidate = sim.Update.Candidate
			p.CandidateSecurity = sim.Update.Security
			p.Origin = sim.Origin
		}
	}
}

func lookupSimUpdate(simUpdates map[string]parsedSimUpdate, pkgName string) (parsedSimUpdate, bool) {
	if len(simUpdates) == 0 {
		return parsedSimUpdate{}, false
	}
	if u, ok := simUpdates[pkgName]; ok {
		return u, true
	}
	if base, _, ok := strings.Cut(pkgName, ":"); ok {
		if u, ok := simUpdates[base]; ok {
			return u, true
		}
	}
	return parsedSimUpdate{}, false
}

var (
	// Matches systemd container scopes with an exact 64-hex container ID:
	//   /system.slice/docker-<64hex>.scope
	//   .../cri-containerd-<64hex>.scope
	//   .../libpod-<64hex>.scope (and Podman cgroup v2 .../libpod-<64hex>.scope/container)
	//   .../crio-<64hex>.scope
	// Never matches host unit services such as docker.service, containerd.service,
	// or docker-update.service.
	cgroupContainerScopeRe = regexp.MustCompile(`/(?:docker|cri-containerd|libpod|crio)-[0-9a-f]{64}\.scope(?:/.*)?$`)

	// Matches Docker cgroupfs paths: /docker/<64hex> (with optional nested sub-cgroup).
	cgroupDockerFSRe = regexp.MustCompile(`(?:^|/)docker/[0-9a-f]{64}(?:/.*)?$`)

	// Matches Podman cgroupfs paths: .../libpod_parent/libpod-<64hex>.
	cgroupLibpodFSRe = regexp.MustCompile(`/libpod_parent/libpod-[0-9a-f]{64}$`)

	// Matches Kubernetes kubepods paths whose final segment is an exact 64-hex container ID.
	cgroupKubepodsRe = regexp.MustCompile(`(?:^|/)kubepods(?:\.slice)?/(?:.+/)?[0-9a-f]{64}$`)
)

func isContainerCgroupPath(cgPath string) bool {
	p := strings.TrimRight(strings.TrimSpace(cgPath), "/")
	if !strings.HasPrefix(p, "/") {
		return false
	}
	return cgroupContainerScopeRe.MatchString(p) ||
		cgroupDockerFSRe.MatchString(p) ||
		cgroupLibpodFSRe.MatchString(p) ||
		cgroupKubepodsRe.MatchString(p)
}

// isContainerCgroup reports whether /proc/<pid>/cgroup content indicates a
// process running inside a real container (Docker, containerd, Podman, or
// Kubernetes) across cgroup v1 and v2 by checking the third colon-delimited
// field of each line against exact 64-hex container ID patterns.
func isContainerCgroup(content string) bool {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if isContainerCgroupPath(parts[2]) {
			return true
		}
	}
	return false
}

// usrmergeAlternatePath returns the alternate path under Debian/Ubuntu usrmerge
// (e.g. /bin/foo <-> /usr/bin/foo, /sbin/foo <-> /usr/sbin/foo, /lib/... <-> /usr/lib/...).
func usrmergeAlternatePath(p string) string {
	clean := filepath.Clean(p)
	for _, prefix := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(clean, prefix) {
			return "/usr" + clean
		}
		usrPrefix := "/usr" + prefix
		if strings.HasPrefix(clean, usrPrefix) {
			return strings.TrimPrefix(clean, "/usr")
		}
	}
	return ""
}

func isPanelManagedExe(exePath, selfExe string) bool {
	clean := filepath.Clean(exePath)
	switch clean {
	case "/usr/local/bin/mui-agent",
		"/usr/local/bin/mui-forward",
		CoreBinaryPath:
		return true
	}
	if selfExe != "" && clean == filepath.Clean(selfExe) {
		return true
	}
	return false
}

type listenerProcEntry struct {
	pid     int
	process string
	ports   []int
	path    string
	deleted bool
	owner   string
	pkg     string
}

// collectUnmanagedListeners classifies each non-loopback listening process as
// container, panel, package, none, or unknown using /proc/<pid>/exe, /proc/<pid>/cgroup,
// and a single batched `dpkg -S` / `apk info --who-owns` invocation (5s timeout).
// Target binaries are NEVER executed.
func collectUnmanagedListeners(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	apps *shared.HealthAppsFacts,
	recordErr func(string, error),
) {
	if facts.Exposure == nil || !facts.Exposure.ListenersChecked {
		return
	}
	apps.ListenersChecked = true
	if len(facts.Exposure.Listeners) == 0 {
		return
	}

	order := make([]string, 0, len(facts.Exposure.Listeners))
	byKey := map[string]*listenerProcEntry{}
	for _, l := range facts.Exposure.Listeners {
		var key string
		if l.PID > 0 {
			key = fmt.Sprintf("pid:%d", l.PID)
		} else {
			key = fmt.Sprintf("nopid:%s:%d", l.Process, l.Port)
		}
		ent, exists := byKey[key]
		if !exists {
			if len(order) >= healthMaxListenerProcs {
				apps.ListenersTruncated = true
				continue
			}
			ent = &listenerProcEntry{
				pid:     l.PID,
				process: shared.SanitizeHealthField(l.Process, 64),
			}
			byKey[key] = ent
			order = append(order, key)
		}
		if !slices.Contains(ent.ports, l.Port) {
			ent.ports = append(ent.ports, l.Port)
		}
	}

	selfExe := env.SelfExePath()
	needPkgLookup := make([]*listenerProcEntry, 0, len(order))
	for _, key := range order {
		ent := byKey[key]
		slices.Sort(ent.ports)
		if ent.pid <= 0 {
			ent.owner = shared.ListenerOwnerUnknown
			continue
		}
		// 1. Check /proc/<pid>/exe symlink target.
		target, err := env.ReadLink(fmt.Sprintf("/proc/%d/exe", ent.pid))
		if err == nil && target != "" {
			if strings.HasSuffix(target, " (deleted)") {
				ent.deleted = true
				target = strings.TrimSuffix(target, " (deleted)")
			}
			ent.path = shared.SanitizeHealthField(target, 256)
		}
		// 2. Check /proc/<pid>/cgroup for container runtimes.
		if rawCgroup, cerr := env.ReadFile(fmt.Sprintf("/proc/%d/cgroup", ent.pid)); cerr == nil {
			if isContainerCgroup(string(rawCgroup)) {
				ent.owner = shared.ListenerOwnerContainer
				continue
			}
		}
		// 3. Identify panel-managed binaries directly by known install paths.
		if ent.path != "" && isPanelManagedExe(ent.path, selfExe) {
			ent.owner = shared.ListenerOwnerPanel
			continue
		}
		if ent.path == "" {
			ent.owner = shared.ListenerOwnerUnknown
			continue
		}
		needPkgLookup = append(needPkgLookup, ent)
	}

	if len(needPkgLookup) > 0 {
		resolvePackageOwners(ctx, env, facts, needPkgLookup, recordErr)
	}

	// Deduplicate entries that resolve to the exact same (path, process, deleted, owner, pkg)
	// (e.g., multiple worker PIDs of the same binary) and merge their listening ports.
	type dedupKey struct {
		path, process, owner, pkg string
		deleted                   bool
	}
	mergedMap := map[dedupKey]*shared.HealthListenerProcess{}
	mergedOrder := make([]dedupKey, 0, len(order))
	for _, key := range order {
		ent := byKey[key]
		dk := dedupKey{
			path:    ent.path,
			process: ent.process,
			owner:   ent.owner,
			pkg:     ent.pkg,
			deleted: ent.deleted,
		}
		existing, ok := mergedMap[dk]
		if !ok {
			lp := &shared.HealthListenerProcess{
				Path:    ent.path,
				Process: ent.process,
				Ports:   slices.Clone(ent.ports),
				Owner:   ent.owner,
				Package: ent.pkg,
				Deleted: ent.deleted,
			}
			mergedMap[dk] = lp
			mergedOrder = append(mergedOrder, dk)
			continue
		}
		for _, port := range ent.ports {
			if !slices.Contains(existing.Ports, port) {
				existing.Ports = append(existing.Ports, port)
			}
		}
		slices.Sort(existing.Ports)
	}

	apps.Listeners = make([]shared.HealthListenerProcess, 0, len(mergedOrder))
	for _, dk := range mergedOrder {
		apps.Listeners = append(apps.Listeners, *mergedMap[dk])
	}
}

func resolvePackageOwners(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	entries []*listenerProcEntry,
	recordErr func(string, error),
) {
	// Build deduplicated query path list including usrmerge twins.
	seenPath := map[string]bool{}
	queryPaths := make([]string, 0, len(entries)*2)
	addQueryPath := func(p string) {
		p = filepath.Clean(p)
		if p == "" || !strings.HasPrefix(p, "/") || seenPath[p] {
			return
		}
		seenPath[p] = true
		queryPaths = append(queryPaths, p)
	}
	for _, e := range entries {
		addQueryPath(e.path)
		if alt := usrmergeAlternatePath(e.path); alt != "" {
			addQueryPath(alt)
		}
	}
	if len(queryPaths) == 0 {
		for _, e := range entries {
			e.owner = shared.ListenerOwnerUnknown
		}
		return
	}

	pkgMgr := ""
	if facts.Patches != nil {
		pkgMgr = facts.Patches.PackageManager
	}
	useAPK := pkgMgr == "apk" || facts.OSFamily == "alpine"

	var owned map[string]string
	var notFound map[string]bool
	var queryErr error

	if useAPK {
		owned, notFound, queryErr = queryAPKPathOwners(ctx, env, queryPaths)
	} else if _, err := env.LookPath("dpkg"); err == nil {
		owned, notFound, queryErr = queryDpkgPathOwners(ctx, env, queryPaths)
	} else if _, err := env.LookPath("apk"); err == nil {
		owned, notFound, queryErr = queryAPKPathOwners(ctx, env, queryPaths)
	} else {
		queryErr = errors.New("未找到 dpkg 或 apk 命令")
	}

	if queryErr != nil {
		recordErr("listener_owner", queryErr)
		for _, e := range entries {
			e.owner = shared.ListenerOwnerUnknown
		}
		return
	}

	for _, e := range entries {
		orig := filepath.Clean(e.path)
		alt := usrmergeAlternatePath(orig)
		if pkg, ok := owned[orig]; ok && pkg != "" {
			e.owner = shared.ListenerOwnerPackage
			e.pkg = pkg
			continue
		}
		if alt != "" {
			if pkg, ok := owned[alt]; ok && pkg != "" {
				e.owner = shared.ListenerOwnerPackage
				e.pkg = pkg
				continue
			}
		}
		// Only classify as "none" when the package manager explicitly confirmed
		// no package owns the path (and its usrmerge twin if queried).
		origMissing := notFound[orig]
		altMissing := alt == "" || notFound[alt]
		if origMissing && altMissing {
			e.owner = shared.ListenerOwnerNone
		} else {
			e.owner = shared.ListenerOwnerUnknown
		}
	}
}

func isCommandTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "超时") || strings.Contains(lower, "deadline exceeded") || strings.Contains(lower, "timed out")
}

func queryDpkgPathOwners(ctx context.Context, env healthEnv, paths []string) (map[string]string, map[string]bool, error) {
	dpkgBin, err := env.LookPath("dpkg")
	if err != nil {
		return nil, nil, fmt.Errorf("未找到 dpkg 命令: %w", err)
	}
	args := append([]string{"-S"}, paths...)
	out, rerr := env.RunWithOptions(ctx, healthPkgOwnerTimeout, nil, dpkgBin, args...)
	if isCommandTimeoutErr(rerr) {
		return nil, nil, rerr
	}
	owned, notFound := parseDpkgSearchOutput(out)
	if rerr != nil && len(owned) == 0 && len(notFound) == 0 {
		return nil, nil, rerr
	}
	return owned, notFound, nil
}

// parseDpkgSearchOutput parses combined stdout/stderr of `dpkg -S <paths...>`.
// Example lines:
//   openssh-server: /usr/sbin/sshd
//   dpkg-query: no path found matching pattern /usr/local/bin/mystery
func parseDpkgSearchOutput(out string) (map[string]string, map[string]bool) {
	owned := map[string]string{}
	notFound := map[string]bool{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := dpkgNoPathRe.FindStringSubmatch(line); len(m) == 2 {
			p := filepath.Clean(strings.TrimSpace(m[1]))
			notFound[p] = true
			continue
		}
		if strings.HasPrefix(line, "dpkg-query:") || strings.HasPrefix(line, "dpkg:") {
			continue
		}
		// Skip diversion lines such as "diversion by ...".
		if strings.HasPrefix(line, "diversion ") {
			continue
		}
		pkgPart, pathPart, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		p := filepath.Clean(strings.TrimSpace(pathPart))
		if !strings.HasPrefix(p, "/") {
			continue
		}
		// Multiple packages can own a directory/file ("pkg1, pkg2: /path"); take the first.
		firstPkg := strings.TrimSpace(strings.Split(pkgPart, ",")[0])
		if base, _, hasArch := strings.Cut(firstPkg, ":"); hasArch {
			firstPkg = base
		}
		firstPkg = shared.SanitizeHealthField(firstPkg, 128)
		if firstPkg != "" {
			owned[p] = firstPkg
		}
	}
	return owned, notFound
}

func queryAPKPathOwners(ctx context.Context, env healthEnv, paths []string) (map[string]string, map[string]bool, error) {
	apkBin, err := env.LookPath("apk")
	if err != nil {
		return nil, nil, fmt.Errorf("未找到 apk 命令: %w", err)
	}
	args := append([]string{"info", "--who-owns"}, paths...)
	out, rerr := env.RunWithOptions(ctx, healthPkgOwnerTimeout, nil, apkBin, args...)
	if isCommandTimeoutErr(rerr) {
		return nil, nil, rerr
	}
	owned, notFound := parseAPKWhoOwnsOutput(out)
	if rerr != nil && len(owned) == 0 && len(notFound) == 0 {
		return nil, nil, rerr
	}
	return owned, notFound, nil
}

// parseAPKWhoOwnsOutput parses `apk info --who-owns <paths...>` output.
// Example lines:
//   /usr/sbin/sshd is owned by openssh-server-9.9_p2-r0
//   ERROR: /usr/local/bin/mystery: Could not find owner package
func parseAPKWhoOwnsOutput(out string) (map[string]string, map[string]bool) {
	owned := map[string]string{}
	notFound := map[string]bool{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if pathPart, pkgPart, ok := strings.Cut(line, " is owned by "); ok {
			p := filepath.Clean(strings.TrimSpace(pathPart))
			pkgVer := strings.TrimSpace(pkgPart)
			pkgName := pkgVer
			if n, _, splitOK := splitAPKNameVersion(pkgVer); splitOK {
				pkgName = n
			}
			pkgName = shared.SanitizeHealthField(pkgName, 128)
			if strings.HasPrefix(p, "/") && pkgName != "" {
				owned[p] = pkgName
			}
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "could not find owner package") || strings.Contains(lower, "no such file") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "ERROR:"))
			if pathPart, _, ok := strings.Cut(rest, ":"); ok {
				p := filepath.Clean(strings.TrimSpace(pathPart))
				if strings.HasPrefix(p, "/") {
					notFound[p] = true
				}
			}
		}
	}
	return owned, notFound
}

// parseAllTCPListeners parses BOTH loopback and non-loopback LISTEN TCP sockets
// from `ss -H -lntp` or `netstat -lntp` so Redis probes can also test
// loopback-only Redis listeners without executing ss/netstat a second time.
func parseAllSSTCPListeners(out string) []shared.IDSListenPort {
	var res []shared.IDSListenPort
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		addr, port, ok := parseAnyAddressPort(fields[3])
		if !ok {
			continue
		}
		var proc string
		var pid int
		if len(fields) > 5 {
			if m := ssUserProcessRe.FindStringSubmatch(strings.Join(fields[5:], " ")); len(m) == 3 {
				proc = shared.SanitizeIDSField(m[1], idsMaxProcessRunes)
				pid, _ = strconv.Atoi(m[2])
			}
		}
		key := fmt.Sprintf("%s:%d:%s", addr, port, proc)
		if seen[key] {
			continue
		}
		seen[key] = true
		res = append(res, shared.IDSListenPort{
			Proto:   "tcp",
			Address: addr,
			Port:    port,
			Process: proc,
			PID:     pid,
		})
	}
	return res
}

func parseAllNetstatTCPListeners(out string) []shared.IDSListenPort {
	var res []shared.IDSListenPort
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "tcp6" {
			continue
		}
		if fields[5] != "LISTEN" {
			continue
		}
		addr, port, ok := parseAnyAddressPort(fields[3])
		if !ok {
			continue
		}
		var proc string
		var pid int
		if len(fields) >= 7 && fields[6] != "-" {
			pidStr, nameStr, found := strings.Cut(fields[6], "/")
			if found {
				pid, _ = strconv.Atoi(pidStr)
				proc = shared.SanitizeHealthField(strings.TrimSuffix(nameStr, ":"), idsMaxProcessRunes)
			}
		}
		key := fmt.Sprintf("%s:%d:%s", addr, port, proc)
		if seen[key] {
			continue
		}
		seen[key] = true
		res = append(res, shared.IDSListenPort{
			Proto:   "tcp",
			Address: addr,
			Port:    port,
			Process: proc,
			PID:     pid,
		})
	}
	return res
}

func parseAnyAddressPort(raw string) (string, int, bool) {
	idx := strings.LastIndexByte(raw, ':')
	if idx < 0 {
		return "", 0, false
	}
	hostPart := strings.Trim(raw[:idx], "[]")
	if zone := strings.LastIndexByte(hostPart, '%'); zone >= 0 {
		hostPart = hostPart[:zone]
	}
	port, err := strconv.Atoi(raw[idx+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	if hostPart == "*" || hostPart == "0.0.0.0" || hostPart == "::" {
		return hostPart, port, true
	}
	addr, err := netip.ParseAddr(hostPart)
	if err != nil {
		return "", 0, false
	}
	return addr.Unmap().String(), port, true
}

// redisConnectAddr picks the local dial address for a listening address:
// 0.0.0.0 / * / loopback IPv4 -> 127.0.0.1 (or exact loopback IP);
// :: / ::1 -> ::1; specific IP -> that exact IP.
func redisConnectAddr(listenAddr string) string {
	s := strings.TrimSpace(strings.Trim(listenAddr, "[]"))
	switch s {
	case "", "*", "0.0.0.0":
		return "127.0.0.1"
	case "::", "::1":
		return "::1"
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() {
			if ip.Is6() {
				return "::1"
			}
			return ip.String()
		}
		return ip.String()
	}
	return "127.0.0.1"
}

func isLoopbackAddrString(s string) bool {
	trimmed := strings.TrimSpace(strings.Trim(s, "[]"))
	if trimmed == "" || trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" {
		return false
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func isRedisContainer(c shared.HealthDockerContainer) bool {
	if strings.Contains(strings.ToLower(c.Image), "redis") {
		return true
	}
	for _, tag := range c.RepoTags {
		if strings.Contains(strings.ToLower(tag), "redis") {
			return true
		}
	}
	return false
}

type redisProbeTarget struct {
	port          int
	connectAddr   string
	listenAddr    string
	containerName string
}

type localIfaceAddrs struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

func isVirtualNonPrimaryIface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{
		"docker", "br-", "veth", "virbr", "cni", "flannel", "cali",
		"kube", "podman", "tun", "tap", "wg", "tailscale", "utun", "dummy",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// selectNonLoopbackAddrFromInterfaces selects a non-loopback host IPv4 address
// (or a non-loopback, non-link-local IPv6 address when ipv6 is true) from up,
// non-loopback interfaces, preferring primary host NICs over virtual bridges/tunnels.
func selectNonLoopbackAddrFromInterfaces(ifaces []localIfaceAddrs, ipv6 bool) string {
	bestTier := 99
	bestAddr := ""
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		virt := isVirtualNonPrimaryIface(iface.Name)
		for _, raw := range iface.Addrs {
			if !raw.IsValid() {
				continue
			}
			addr := raw.Unmap()
			if ipv6 {
				if !addr.Is6() || raw.Is4In6() {
					continue
				}
			} else {
				if !addr.Is4() {
					continue
				}
			}
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			tier := 0
			if virt {
				tier += 2
			}
			if ipv6 && addr.IsPrivate() {
				// Prefer global unicast IPv6 over ULA (fc00::/7), while allowing ULA when no global IPv6 exists.
				tier++
			}
			s := addr.String()
			if tier < bestTier || (tier == bestTier && (bestAddr == "" || s < bestAddr)) {
				bestTier = tier
				bestAddr = s
			}
		}
	}
	return bestAddr
}

func selectLocalNonLoopbackAddr(ipv6 bool) string {
	return selectNonLoopbackAddrFromInterfaces(localInterfaces(), ipv6)
}

func localInterfaces() []localIfaceAddrs {
	netIfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	list := make([]localIfaceAddrs, 0, len(netIfaces))
	for _, nif := range netIfaces {
		if nif.Flags&net.FlagUp == 0 || nif.Flags&net.FlagLoopback != 0 {
			continue
		}
		rawAddrs, err := nif.Addrs()
		if err != nil {
			continue
		}
		var addrs []netip.Addr
		for _, a := range rawAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if parsed, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, parsed)
			}
		}
		list = append(list, localIfaceAddrs{
			Name:  nif.Name,
			Flags: nif.Flags,
			Addrs: addrs,
		})
	}
	return list
}

func normalizeRedisProbeResult(res string) string {
	switch res {
	case shared.RedisAuthNone, shared.RedisAuthProtected, shared.RedisAuthRequired, shared.RedisAuthUnknown:
		return res
	default:
		return shared.RedisAuthUnknown
	}
}

func isWildcardIPv4Addr(s string) bool {
	trimmed := strings.TrimSpace(strings.Trim(s, "[]"))
	return trimmed == "" || trimmed == "*" || trimmed == "0.0.0.0"
}

func isWildcardIPv6Addr(s string) bool {
	return strings.TrimSpace(strings.Trim(s, "[]")) == "::"
}

func collectRedisProbes(
	ctx context.Context,
	env healthEnv,
	allTCPListeners []shared.IDSListenPort,
	docker *shared.HealthDockerFacts,
) []shared.HealthRedisProbe {
	byKey := map[string]*redisProbeTarget{}
	var order []string
	addTarget := func(t redisProbeTarget) {
		if t.port < 1 || t.port > 65535 {
			return
		}
		key := fmt.Sprintf("%s:%d", t.connectAddr, t.port)
		if existing, ok := byKey[key]; ok {
			// Prefer non-loopback listenAddr and preserve containerName when both host listener and Docker port match.
			if isLoopbackAddrString(existing.listenAddr) && !isLoopbackAddrString(t.listenAddr) {
				existing.listenAddr = t.listenAddr
			}
			if existing.containerName == "" && t.containerName != "" {
				existing.containerName = t.containerName
			}
			return
		}
		if len(order) >= healthMaxRedisTargets {
			return
		}
		cp := t
		byKey[key] = &cp
		order = append(order, key)
	}

	// 1. Docker redis containers with published TCP ports (added first so container attribution is preserved).
	if docker != nil && docker.DockerPresent {
		for _, c := range docker.Containers {
			if !isRedisContainer(c) {
				continue
			}
			for _, p := range c.Ports {
				if p.HostPort < 1 || p.HostPort > 65535 {
					continue
				}
				if p.Proto != "" && !strings.EqualFold(p.Proto, "tcp") {
					continue
				}
				listen := p.HostIP
				if listen == "" {
					listen = "0.0.0.0"
				}
				addTarget(redisProbeTarget{
					port:          p.HostPort,
					connectAddr:   redisConnectAddr(listen),
					listenAddr:    shared.SanitizeHealthField(listen, 64),
					containerName: shared.SanitizeHealthField(c.Name, 128),
				})
			}
		}
	}

	// 2. Host listeners with process name `redis-server`.
	for _, l := range allTCPListeners {
		if !strings.EqualFold(strings.TrimSpace(l.Process), "redis-server") {
			continue
		}
		addTarget(redisProbeTarget{
			port:        l.Port,
			connectAddr: redisConnectAddr(l.Address),
			listenAddr:  shared.SanitizeHealthField(l.Address, 64),
		})
	}

	if len(order) == 0 {
		return nil
	}

	probes := make([]shared.HealthRedisProbe, 0, len(order))
	for _, key := range order {
		t := byKey[key]
		p := shared.HealthRedisProbe{
			Port:          t.port,
			ConnectAddr:   t.connectAddr,
			ListenAddr:    t.listenAddr,
			ContainerName: t.containerName,
		}
		switch {
		case isLoopbackAddrString(t.listenAddr):
			// Loopback-only listener: probe from loopback only.
			p.LoopbackResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, t.connectAddr, t.connectAddr, t.port))
		case isWildcardIPv4Addr(t.listenAddr):
			// Wildcard IPv4 (0.0.0.0 / *): probe loopback and a host non-loopback IPv4 source/target.
			p.LoopbackResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, "127.0.0.1", "127.0.0.1", t.port))
			extIP := strings.TrimSpace(env.NonLoopbackAddr(false))
			if extIP == "" {
				p.ExternalResult = shared.RedisAuthUnknown
			} else {
				p.ExternalAddr = shared.SanitizeHealthField(extIP, 64)
				p.ExternalResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, extIP, extIP, t.port))
			}
		case isWildcardIPv6Addr(t.listenAddr):
			// Wildcard IPv6 (::): probe ::1 and a host non-loopback, non-link-local IPv6 source/target.
			p.LoopbackResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, "::1", "::1", t.port))
			extIP := strings.TrimSpace(env.NonLoopbackAddr(true))
			if extIP == "" {
				p.ExternalResult = shared.RedisAuthUnknown
			} else {
				p.ExternalAddr = shared.SanitizeHealthField(extIP, 64)
				p.ExternalResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, extIP, extIP, t.port))
			}
		default:
			// Specific non-loopback IP: connect directly to that IP with that IP as non-loopback source.
			extIP := strings.TrimSpace(strings.Trim(t.listenAddr, "[]"))
			p.ExternalAddr = shared.SanitizeHealthField(extIP, 64)
			p.ExternalResult = normalizeRedisProbeResult(env.ProbeRedis(ctx, extIP, extIP, t.port))
		}
		probes = append(probes, p)
	}
	return probes
}

func classifyRedisPingReply(resp []byte) string {
	if len(resp) == 0 {
		return shared.RedisAuthUnknown
	}
	if bytes.HasPrefix(resp, []byte("+PONG")) {
		return shared.RedisAuthNone
	}
	if len(resp) >= 7 && strings.EqualFold(string(resp[:7]), "-DENIED") &&
		(len(resp) == 7 || resp[7] == ' ' || resp[7] == '\r' || resp[7] == '\n' || resp[7] == ':') {
		return shared.RedisAuthProtected
	}
	return shared.RedisAuthRequired
}

// probeRedisTCPFrom performs a strictly read-only unauthenticated PING check:
// dials targetAddr:port (binding localAddr as source IP when non-empty) with 2s
// timeout, sends ONLY "PING\r\n", reads at most 64 bytes, closes immediately,
// and NEVER returns raw response bytes.
func probeRedisTCPFrom(ctx context.Context, localAddr, targetAddr string, port int) string {
	target := net.JoinHostPort(strings.TrimSpace(strings.Trim(targetAddr, "[]")), strconv.Itoa(port))
	dialer := net.Dialer{Timeout: healthRedisProbeTimeout}
	if cleanedLocal := strings.TrimSpace(strings.Trim(localAddr, "[]")); cleanedLocal != "" {
		if ip := net.ParseIP(cleanedLocal); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, healthRedisProbeTimeout)
	defer cancel()

	conn, err := dialer.DialContext(dialCtx, "tcp", target)
	if err != nil {
		return shared.RedisAuthUnknown
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(healthRedisProbeTimeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return shared.RedisAuthUnknown
	}
	var buf [healthRedisMaxRespBytes]byte
	n, err := conn.Read(buf[:])
	if n == 0 && err != nil {
		return shared.RedisAuthUnknown
	}
	return classifyRedisPingReply(buf[:n])
}
