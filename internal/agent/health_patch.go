package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	healthScanUpdateTimeout    = 90 * time.Second
	healthIndexRefreshInterval = 24 * time.Hour
	healthMaxPackageUpdates    = 500
	healthMaxRebootPkgs        = 50
	healthMaxAPTMainConfBytes  = 64 * 1024
	healthMaxRebootPkgsBytes   = 64 * 1024

	dpkgFrontendLockPath = "/var/lib/dpkg/lock-frontend"
	apkDBLockPath        = "/lib/apk/db/lock"
)

var (
	// Matches `Inst <pkg> [<oldver>] (<newver> <origin1>[, <origin2>] [<arch>]) ...`
	// Note that [oldver] is omitted for newly pulled dependency packages (such as
	// new linux-image-* packages under dist-upgrade) and extra [...] clauses may
	// follow the closing parenthesis on Debian/Ubuntu.
	aptInstLineRe = regexp.MustCompile(`^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^)]+)\)`)

	// Matches both apk-tools 2 `(1/16) Upgrading pkg (old -> new)` and
	// apk-tools 3 `( 1/14) Upgrading pkg (old -> new)`.
	apkUpgradeLineRe = regexp.MustCompile(`^\(\s*\d+\s*/\s*\d+\)\s+Upgrading\s+(\S+)\s+\(([^\s)]+)\s*(?:->|→)\s*([^\s)]+)\)`)

	// Matches `APT::Periodic::Unattended-Upgrade "1";` in apt-config dump output.
	aptPeriodicUnattendedRe = regexp.MustCompile(`(?i)^APT::Periodic::Unattended-Upgrade\s+"([^"]*)"\s*;?\s*$`)

	// Matches concrete Debian/Ubuntu kernel package names such as
	// linux-image-6.1.0-28-amd64 or linux-image-unsigned-6.8.0-51-generic.
	debianKernelPkgRe = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9][^\s]+)$`)
	urlCredsRe        = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+(?::[^/\s@]*)?)@`)
)

func redactURLCredentials(s string) string {
	return urlCredsRe.ReplaceAllString(s, "${1}[REDACTED]@")
}

func classifyAPTConfReadError(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission) || os.IsPermission(err):
		return "permission denied"
	case errors.Is(err, os.ErrInvalid):
		return "not a regular file"
	default:
		return "read error"
	}
}

type parsedSimUpdate struct {
	Update shared.HealthPackageUpdate
	Origin string // distro | third_party | ""
}

func collectPatchFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) {
	collectPatchFactsWithOptions(ctx, env, facts, nil, recordErr)
}

func collectPatchFactsWithOptions(ctx context.Context, env healthEnv, facts *shared.HealthFacts, opts *shared.HealthScanOptions, recordErr func(string, error)) map[string]parsedSimUpdate {
	pf := &shared.HealthPatchFacts{}
	facts.Patches = pf
	skipRefresh := opts != nil && opts.SkipIndexRefresh

	switch {
	case facts.OSFamily == "alpine":
		return collectAPKPatchFacts(ctx, env, pf, skipRefresh, recordErr)
	case facts.OSFamily == "debian" || facts.OSFamily == "ubuntu":
		return collectAPTPatchFacts(ctx, env, pf, skipRefresh, recordErr)
	default:
		if _, err := env.LookPath("apt-get"); err == nil {
			return collectAPTPatchFacts(ctx, env, pf, skipRefresh, recordErr)
		} else if _, err := env.LookPath("apk"); err == nil {
			return collectAPKPatchFacts(ctx, env, pf, skipRefresh, recordErr)
		} else {
			pf.PackageManager = "unknown"
			return nil
		}
	}
}

func collectAPTPatchFacts(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts, skipRefresh bool, recordErr func(string, error)) map[string]parsedSimUpdate {
	pf.PackageManager = "apt"
	if skipRefresh {
		pf.IndexRefreshDisabled = true
	}

	aptGetBin, err := env.LookPath("apt-get")
	if err != nil {
		recordErr("patch_sim", fmt.Errorf("未找到 apt-get 命令: %w", err))
		collectAPTRebootFacts(ctx, env, pf)
		collectAPTAutoUpdateFacts(ctx, env, pf, recordErr)
		return nil
	}

	if locked, lerr := env.CheckPOSIXLock(dpkgFrontendLockPath); lerr == nil && locked {
		pf.Locked = true
		pf.LockDetail = dpkgFrontendLockPath
	}

	stateDir := env.StateDir()
	aptListsDir := filepath.Join(stateDir, "apt-lists")
	aptCacheDir := filepath.Join(stateDir, "apt-cache")
	refreshStampPath := filepath.Join(stateDir, "apt-index-refreshed-at")

	if last, ok := readIndexRefreshTime(env, refreshStampPath); ok {
		pf.IndexRefreshedAt = &last
	}

	var simMap map[string]parsedSimUpdate
	if prepErr := prepareIsolatedAPTDirs(env, stateDir, aptListsDir, aptCacheDir); prepErr != nil {
		recordErr("patch_sim", fmt.Errorf("初始化独立 apt 目录失败: %w", prepErr))
	} else if !pf.Locked {
		commonArgs := []string{
			"-o", "Dir::State::Lists=" + aptListsDir,
			"-o", "Dir::Cache=" + aptCacheDir,
			"-o", "Dir::Cache::pkgcache=",
			"-o", "Dir::Cache::srcpkgcache=",
		}
		baseEnv := []string{
			"DEBIAN_FRONTEND=noninteractive",
		}

		listsEmpty := !dirHasRegularIndexFiles(env, aptListsDir)
		needRefresh := !skipRefresh && (pf.IndexRefreshedAt == nil || listsEmpty || env.Now().Sub(*pf.IndexRefreshedAt) >= healthIndexRefreshInterval)
		if needRefresh {
			pf.IndexRefreshAttempted = true
			aptConfPath, cleanupConf, confErr := createEphemeralAPTHookClearConfig(env, stateDir)
			if confErr != nil {
				pf.IndexRefreshError = shared.SanitizeHealthField(redactURLCredentials(confErr.Error()), healthMaxErrorRunes)
			} else {
				defer cleanupConf()
				updateEnv := append(append([]string(nil), baseEnv...), "APT_CONFIG="+aptConfPath)
				updateArgs := append(append([]string(nil), commonArgs...), "-o", "APT::Update::Error-Mode=any", "update")
				if _, uerr := env.RunWithOptions(ctx, healthScanUpdateTimeout, updateEnv, aptGetBin, updateArgs...); uerr != nil {
					pf.IndexRefreshError = shared.SanitizeHealthField(redactURLCredentials(uerr.Error()), healthMaxErrorRunes)
				} else {
					now := env.Now().UTC()
					pf.IndexRefreshedAt = &now
					_ = env.WriteFile(refreshStampPath, []byte(now.Format(time.RFC3339)+"\n"), 0644)
					listsEmpty = false
				}
			}
		}

		if !listsEmpty && (pf.IndexRefreshedAt != nil || skipRefresh) {
			simArgs := append(append([]string(nil), commonArgs...), "-s", "dist-upgrade")
			simOut, serr := env.RunWithOptions(ctx, healthScanCommandTimeout, baseEnv, aptGetBin, simArgs...)
			if serr != nil {
				recordErr("patch_sim", errors.New(redactURLCredentials(serr.Error())))
			} else {
				trimmedOut, outTrunc := boundPatchSimulateOutput(simOut)
				pf.SimulateOutputTruncated = outTrunc
				detailed := parseAPTSimulateDetailed(trimmedOut)
				simMap = indexParsedSimUpdates(detailed)
				applyParsedUpdates(pf, extractSimUpdates(detailed))
			}
		} else if skipRefresh && dirHasRegularIndexFiles(env, "/var/lib/apt/lists") {
			// Helper's isolated index has never been refreshed yet; simulate read-only
			// against the host's existing /var/lib/apt/lists without touching network or host state.
			sysSimArgs := []string{
				"-o", "Dir::Cache=" + aptCacheDir,
				"-o", "Dir::Cache::pkgcache=",
				"-o", "Dir::Cache::srcpkgcache=",
				"-s", "dist-upgrade",
			}
			simOut, serr := env.RunWithOptions(ctx, healthScanCommandTimeout, baseEnv, aptGetBin, sysSimArgs...)
			if serr != nil {
				recordErr("patch_sim", errors.New(redactURLCredentials(serr.Error())))
			} else {
				trimmedOut, outTrunc := boundPatchSimulateOutput(simOut)
				pf.SimulateOutputTruncated = outTrunc
				detailed := parseAPTSimulateDetailed(trimmedOut)
				simMap = indexParsedSimUpdates(detailed)
				applyParsedUpdates(pf, extractSimUpdates(detailed))
			}
		} else if skipRefresh {
			recordErr("patch_sim", errors.New("已关闭刷新软件源且本地无可用索引，无法模拟升级"))
		} else if pf.IndexRefreshError != "" {
			recordErr("patch_sim", errors.New("软件源索引从未成功刷新: "+pf.IndexRefreshError))
		} else {
			recordErr("patch_sim", errors.New("软件源索引目录为空，无法模拟升级"))
		}
	}

	collectAPTRebootFacts(ctx, env, pf)
	collectAPTAutoUpdateFacts(ctx, env, pf, recordErr)
	return simMap
}

// cleanupLegacyAPTConfigs removes legacy world-readable (0644) apt config
// copies created by older Agent builds directly inside stateDir. Errors are
// returned with path and error kind only (never file contents or credentials).
func cleanupLegacyAPTConfigs(stateDir string) error {
	for _, name := range []string{"apt-clear-hooks.conf", "apt.conf"} {
		p := filepath.Join(stateDir, name)
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("清理历史 apt 配置副本 %s 失败（%s）", p, classifyAPTConfReadError(err))
		}
	}
	return nil
}

func cleanupLegacyAPTConfigsEnv(env healthEnv, stateDir string) error {
	for _, name := range []string{"apt-clear-hooks.conf", "apt.conf"} {
		p := filepath.Join(stateDir, name)
		if err := env.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("清理历史 apt 配置副本 %s 失败（%s）", p, classifyAPTConfReadError(err))
		}
	}
	return nil
}

// prepareIsolatedAPTDirs ensures isolated apt list/cache directories exist,
// grants _apt ownership on partial download directories, and removes any legacy
// world-readable 0644 apt config copies left by older Agent builds.
func prepareIsolatedAPTDirs(env healthEnv, stateDir, aptListsDir, aptCacheDir string) error {
	// Clean up legacy 0644 config copies created directly inside stateDir.
	if err := cleanupLegacyAPTConfigsEnv(env, stateDir); err != nil {
		return err
	}

	listsPartial := filepath.Join(aptListsDir, "partial")
	cachePartial := filepath.Join(aptCacheDir, "archives", "partial")
	for _, dir := range []string{
		stateDir,
		aptListsDir,
		listsPartial,
		aptCacheDir,
		filepath.Join(aptCacheDir, "archives"),
		cachePartial,
	} {
		// 0755 allows apt's _apt sandbox user to traverse to partial/ while
		// preventing unprivileged users from modifying helper state.
		if err := env.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	_ = env.ChownAPT(listsPartial)
	_ = env.ChownAPT(cachePartial)
	return nil
}

// createEphemeralAPTHookClearConfig writes a root-only (0700 dir, 0600 files)
// temporary APT_CONFIG only for the duration of `apt-get update` so
// APT::Update::* hooks are cleared without leaving any persistent or
// world-readable copy of /etc/apt/apt.conf on disk.
func createEphemeralAPTHookClearConfig(env healthEnv, stateDir string) (string, func(), error) {
	privateDir := filepath.Join(stateDir, "apt-private")
	if err := env.MkdirAll(privateDir, 0700); err != nil {
		return "", nil, err
	}
	clearHooksPath := filepath.Join(privateDir, "apt-clear-hooks.conf")
	aptConfPath := filepath.Join(privateDir, "apt.conf")
	cleanup := func() {
		_ = env.Remove(clearHooksPath)
		_ = env.Remove(aptConfPath)
	}

	var clearBuf strings.Builder
	existing, err := env.ReadRegularFileLimit("/etc/apt/apt.conf", healthMaxAPTMainConfBytes)
	if err == nil && len(existing) > 0 {
		clearBuf.Write(existing)
		if existing[len(existing)-1] != '\n' {
			clearBuf.WriteByte('\n')
		}
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) && !os.IsNotExist(err) {
		return "", nil, fmt.Errorf("读取 /etc/apt/apt.conf 失败: %s", classifyAPTConfReadError(err))
	}
	clearBuf.WriteString("#clear APT::Update::Pre-Invoke;\n")
	clearBuf.WriteString("#clear APT::Update::Post-Invoke;\n")
	clearBuf.WriteString("#clear APT::Update::Post-Invoke-Success;\n")
	if err := env.WriteFile(clearHooksPath, []byte(clearBuf.String()), 0600); err != nil {
		cleanup()
		return "", nil, err
	}

	aptConf := fmt.Sprintf("Dir::Etc::main %q;\n", clearHooksPath)
	if err := env.WriteFile(aptConfPath, []byte(aptConf), 0600); err != nil {
		cleanup()
		return "", nil, err
	}
	return aptConfPath, cleanup, nil
}

func collectAPTRebootFacts(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts) {
	pf.RebootChecked = true

	if mt, ok := env.StatModTime("/var/run/reboot-required"); ok {
		pf.RebootRequiredFile = true
		t := mt.UTC()
		pf.RebootRequiredAt = &t
		if raw, err := env.ReadRegularFileLimit("/var/run/reboot-required.pkgs", healthMaxRebootPkgsBytes); err == nil {
			pf.RebootRequiredPkgs = parseRebootRequiredPkgs(string(raw))
		}
	}

	if rel, err := env.KernelRelease(); err == nil {
		pf.RunningKernel = shared.SanitizeHealthField(rel, 96)
	}

	dpkgQueryBin, err := env.LookPath("dpkg-query")
	if err != nil {
		return
	}
	out, qerr := env.Run(ctx, dpkgQueryBin, "-W", "-f=${Status}\t${Package}\t${Version}\n", "linux-image-*")
	if qerr != nil && !strings.Contains(strings.ToLower(out+" "+qerr.Error()), "no packages found") {
		return
	}
	latest := parseDebianInstalledLatestKernel(out, pf.RunningKernel)
	if latest != "" {
		pf.LatestInstalledKernel = latest
		if mt, ok := env.StatModTime("/boot/vmlinuz-" + latest); ok {
			t := mt.UTC()
			pf.LatestKernelInstalledAt = &t
		}
	}
}

func collectAPTAutoUpdateFacts(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts, recordErr func(string, error)) {
	pf.AutoUpdateChecked = true

	if dpkgQueryBin, err := env.LookPath("dpkg-query"); err == nil {
		out, qerr := env.Run(ctx, dpkgQueryBin, "-W", "-f=${Status}\n", "unattended-upgrades")
		if qerr == nil && strings.Contains(out, "install ok installed") {
			pf.UnattendedUpgradesInstalled = true
		}
	} else {
		recordErr("patch_auto", fmt.Errorf("未找到 dpkg-query 命令: %w", err))
		return
	}

	if aptConfigBin, err := env.LookPath("apt-config"); err == nil {
		out, cerr := env.Run(ctx, aptConfigBin, "dump", "APT::Periodic::Unattended-Upgrade")
		if cerr != nil {
			recordErr("patch_auto", cerr)
			return
		}
		pf.APTPeriodicUnattendedUpgrade = parseAPTConfigUnattendedUpgrade(out)
	} else {
		recordErr("patch_auto", fmt.Errorf("未找到 apt-config 命令: %w", err))
		return
	}

	if systemctlBin, err := env.LookPath("systemctl"); err == nil {
		out, serr := env.Run(ctx, systemctlBin, "is-enabled", "apt-daily-upgrade.timer")
		state := firstTrimmedLine(out)
		if state != "" {
			pf.APTDailyUpgradeTimerState = shared.SanitizeHealthField(strings.ToLower(state), 32)
		} else if serr != nil {
			if strings.Contains(serr.Error(), "超时") {
				recordErr("patch_auto", serr)
				return
			}
			pf.APTDailyUpgradeTimerState = "unknown"
		}
	} else {
		pf.APTDailyUpgradeTimerState = "unavailable"
	}
}

func collectAPKPatchFacts(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts, skipRefresh bool, recordErr func(string, error)) map[string]parsedSimUpdate {
	pf.PackageManager = "apk"
	if skipRefresh {
		pf.IndexRefreshDisabled = true
	}

	apkBin, err := env.LookPath("apk")
	if err != nil {
		recordErr("patch_sim", fmt.Errorf("未找到 apk 命令: %w", err))
		collectAPKRebootFacts(ctx, env, pf, "")
		return nil
	}

	if locked, lerr := env.CheckProcLock(apkDBLockPath); lerr == nil && locked {
		pf.Locked = true
		pf.LockDetail = apkDBLockPath
	}

	stateDir := env.StateDir()
	apkCacheDir := filepath.Join(stateDir, "apk-cache")
	refreshStampPath := filepath.Join(stateDir, "apk-index-refreshed-at")

	if last, ok := readIndexRefreshTime(env, refreshStampPath); ok {
		pf.IndexRefreshedAt = &last
	}

	var simMap map[string]parsedSimUpdate
	if err := env.MkdirAll(apkCacheDir, 0755); err != nil {
		recordErr("patch_sim", fmt.Errorf("初始化独立 apk 缓存目录失败: %w", err))
	} else if !pf.Locked {
		cacheEmpty := !dirHasRegularIndexFiles(env, apkCacheDir)
		needRefresh := !skipRefresh && (pf.IndexRefreshedAt == nil || cacheEmpty || env.Now().Sub(*pf.IndexRefreshedAt) >= healthIndexRefreshInterval)
		if needRefresh {
			pf.IndexRefreshAttempted = true
			out, uerr := env.Run(ctx, apkBin, "--cache-dir", apkCacheDir, "update")
			if uerr != nil {
				if isAPKLockError(out, uerr) {
					pf.Locked = true
					pf.LockDetail = apkDBLockPath
				} else {
					pf.IndexRefreshError = shared.SanitizeHealthField(uerr.Error(), healthMaxErrorRunes)
				}
			} else {
				now := env.Now().UTC()
				pf.IndexRefreshedAt = &now
				_ = env.WriteFile(refreshStampPath, []byte(now.Format(time.RFC3339)+"\n"), 0644)
				cacheEmpty = false
			}
		}

		if !pf.Locked {
			if !cacheEmpty && (pf.IndexRefreshedAt != nil || skipRefresh) {
				simArgs := []string{"--cache-dir", apkCacheDir, "upgrade", "--simulate"}
				if skipRefresh {
					simArgs = append([]string{"--no-network"}, simArgs...)
				}
				simOut, serr := env.Run(ctx, apkBin, simArgs...)
				if serr != nil {
					if isAPKLockError(simOut, serr) {
						pf.Locked = true
						pf.LockDetail = apkDBLockPath
					} else {
						recordErr("patch_sim", serr)
					}
				} else {
					trimmedOut, outTrunc := boundPatchSimulateOutput(simOut)
					pf.SimulateOutputTruncated = outTrunc
					updates := parseAPKUpgradeSimulate(trimmedOut)
					simMap = indexAPKSimUpdates(updates)
					applyParsedUpdates(pf, updates)
				}
			} else if skipRefresh {
				simOut, serr := env.Run(ctx, apkBin, "--no-network", "upgrade", "--simulate")
				if serr != nil {
					if isAPKLockError(simOut, serr) {
						pf.Locked = true
						pf.LockDetail = apkDBLockPath
					} else {
						recordErr("patch_sim", serr)
					}
				} else {
					trimmedOut, outTrunc := boundPatchSimulateOutput(simOut)
					pf.SimulateOutputTruncated = outTrunc
					updates := parseAPKUpgradeSimulate(trimmedOut)
					simMap = indexAPKSimUpdates(updates)
					applyParsedUpdates(pf, updates)
				}
			} else if pf.IndexRefreshError != "" {
				recordErr("patch_sim", errors.New("软件源索引从未成功刷新: "+pf.IndexRefreshError))
			} else {
				recordErr("patch_sim", errors.New("软件源索引缓存为空，无法模拟升级"))
			}
		}
	}

	collectAPKRebootFacts(ctx, env, pf, apkBin)
	return simMap
}

func collectAPKRebootFacts(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts, apkBin string) {
	pf.RebootChecked = true

	if rel, err := env.KernelRelease(); err == nil {
		pf.RunningKernel = shared.SanitizeHealthField(rel, 96)
	}
	if apkBin == "" {
		return
	}

	pkgNames := []string{"linux-virt", "linux-lts"}
	if flavor := alpineKernelFlavor(pf.RunningKernel); flavor != "" {
		cand := "linux-" + flavor
		if !slices.Contains(pkgNames, cand) {
			pkgNames = append([]string{cand}, pkgNames...)
		}
	}
	args := append([]string{"list", "--installed"}, pkgNames...)
	out, err := env.Run(ctx, apkBin, args...)
	if err != nil {
		return
	}
	latestPkg, latestVer := parseAlpineInstalledKernel(out, pf.RunningKernel)
	if latestVer != "" {
		pf.LatestInstalledKernel = latestVer
		flavor := strings.TrimPrefix(latestPkg, "linux-")
		if flavor != "" {
			if mt, ok := env.StatModTime("/boot/vmlinuz-" + flavor); ok {
				t := mt.UTC()
				pf.LatestKernelInstalledAt = &t
			}
		}
	}
}

func isAPKLockError(out string, err error) bool {
	combined := strings.ToLower(out)
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "unable to lock database") ||
		strings.Contains(combined, "failed to open apk database")
}

func readIndexRefreshTime(env healthEnv, path string) (time.Time, bool) {
	raw, err := env.ReadRegularFileLimit(path, 128)
	if err != nil {
		return time.Time{}, false
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func dirHasRegularIndexFiles(env healthEnv, dir string) bool {
	names, err := env.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, n := range names {
		if n != "" && n != "lock" && n != "partial" && !strings.HasPrefix(n, ".") {
			return true
		}
	}
	return false
}

func firstTrimmedLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// parseAPTSimulate parses `apt-get -s dist-upgrade` output into package update records.
func parseAPTSimulate(out string) []shared.HealthPackageUpdate {
	return extractSimUpdates(parseAPTSimulateDetailed(out))
}

func parseAPTSimulateDetailed(out string) []parsedSimUpdate {
	var updates []parsedSimUpdate
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		m := aptInstLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := shared.SanitizeHealthField(m[1], 128)
		current := shared.SanitizeHealthField(m[2], 96)
		paren := strings.TrimSpace(m[3])
		if name == "" || paren == "" {
			continue
		}
		candidate, rest, _ := strings.Cut(paren, " ")
		candidate = shared.SanitizeHealthField(candidate, 96)
		if candidate == "" {
			continue
		}
		origin, isSecurity := classifyAPTOrigins(rest)
		updates = append(updates, parsedSimUpdate{
			Update: shared.HealthPackageUpdate{
				Name:      name,
				Current:   current,
				Candidate: candidate,
				Security:  isSecurity,
			},
			Origin: origin,
		})
	}
	return updates
}

func extractSimUpdates(detailed []parsedSimUpdate) []shared.HealthPackageUpdate {
	out := make([]shared.HealthPackageUpdate, 0, len(detailed))
	for _, d := range detailed {
		out = append(out, d.Update)
	}
	return out
}

func indexParsedSimUpdates(detailed []parsedSimUpdate) map[string]parsedSimUpdate {
	if len(detailed) == 0 {
		return nil
	}
	out := make(map[string]parsedSimUpdate, len(detailed))
	for _, d := range detailed {
		out[d.Update.Name] = d
	}
	return out
}

func indexAPKSimUpdates(updates []shared.HealthPackageUpdate) map[string]parsedSimUpdate {
	if len(updates) == 0 {
		return nil
	}
	out := make(map[string]parsedSimUpdate, len(updates))
	for _, u := range updates {
		out[u.Name] = parsedSimUpdate{
			Update: u,
			Origin: "", // apk upgrade --simulate does not emit repo origin metadata.
		}
	}
	return out
}

func isDistroAPTOrigin(originName string) bool {
	switch strings.ToLower(strings.TrimSpace(originName)) {
	case "ubuntu", "ubuntuesm", "ubuntuesmapps", "ubuntuesminfra",
		"debian", "debian-security", "raspbian":
		return true
	}
	return false
}

// classifyAPTOrigins inspects the origin list inside an apt Inst line such as:
//   - "Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64]" -> ("distro", true)
//   - "Debian-Security:12/oldstable-security [arm64]" -> ("distro", true)
//   - "Docker:noble [amd64]" -> ("third_party", false)
//   - "apt.postgresql.org:noble-pgdg [amd64]" -> ("third_party", false)
// Third-party repositories NEVER receive Security=true, even if an archive ends with "-security".
func classifyAPTOrigins(raw string) (origin string, security bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, "["); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return "", false
	}
	hasDistro := false
	hasDistroSecurity := false
	hasAnyOrigin := false
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		hasAnyOrigin = true
		originName, suitePart, hasColon := strings.Cut(part, ":")
		distro := hasColon && isDistroAPTOrigin(originName)
		if distro {
			hasDistro = true
		}
		archive := part
		if hasColon {
			archive = suitePart
		}
		if slash := strings.LastIndex(archive, "/"); slash >= 0 {
			archive = archive[slash+1:]
		}
		archive = strings.TrimSpace(archive)
		if fields := strings.Fields(archive); len(fields) > 0 {
			archive = fields[0]
		}
		if distro && strings.HasSuffix(strings.ToLower(archive), "-security") {
			hasDistroSecurity = true
		}
	}
	if hasDistro {
		return shared.PackageOriginDistro, hasDistroSecurity
	}
	if hasAnyOrigin {
		return shared.PackageOriginThirdParty, false
	}
	return "", false
}

// aptOriginsContainSecurity is kept as a helper wrapper over classifyAPTOrigins.
func aptOriginsContainSecurity(raw string) bool {
	_, sec := classifyAPTOrigins(raw)
	return sec
}

// parseAPKUpgradeSimulate parses `apk upgrade --simulate` output for both
// apk-tools 2 and apk-tools 3. Alpine has no separate security channel, so
// every upgradable package is marked Security: true.
func parseAPKUpgradeSimulate(out string) []shared.HealthPackageUpdate {
	var updates []shared.HealthPackageUpdate
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := apkUpgradeLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := shared.SanitizeHealthField(m[1], 128)
		cur := shared.SanitizeHealthField(m[2], 96)
		cand := shared.SanitizeHealthField(m[3], 96)
		if name == "" || cand == "" {
			continue
		}
		updates = append(updates, shared.HealthPackageUpdate{
			Name:      name,
			Current:   cur,
			Candidate: cand,
			Security:  true,
		})
	}
	return updates
}

// boundPatchSimulateOutput detects when apt/apk simulation stdout exceeded
// healthMaxOutputBytes (runFixedCommandEnv retains +1 sentinel byte). When
// truncated, any partial trailing line past the last newline is dropped so
// parsers only evaluate complete lines while reporting SimulateOutputTruncated.
func boundPatchSimulateOutput(out string) (string, bool) {
	if len(out) <= healthMaxOutputBytes {
		return out, false
	}
	capped := out[:healthMaxOutputBytes]
	if nl := strings.LastIndexByte(capped, '\n'); nl >= 0 {
		capped = capped[:nl+1]
	}
	return capped, true
}

// applyParsedUpdates records totals and enforces the 500-package upload cap.
// When more than 500 packages are upgradable, only counts and core security
// candidate packages are uploaded; authoritative critical-package judgment
// always runs on the panel.
func applyParsedUpdates(pf *shared.HealthPatchFacts, updates []shared.HealthPackageUpdate) {
	pf.Simulated = true
	pf.TotalUpdates = len(updates)
	secCount := 0
	for _, u := range updates {
		if u.Security {
			secCount++
		}
	}
	pf.SecurityUpdates = secCount
	if len(updates) <= healthMaxPackageUpdates {
		pf.Updates = updates
		pf.UpdatesTruncated = false
		return
	}
	pf.UpdatesTruncated = true
	kept := make([]shared.HealthPackageUpdate, 0, 64)
	for _, u := range updates {
		if isPayloadCapPriorityPkg(u.Name) {
			kept = append(kept, u)
			if len(kept) >= healthMaxPackageUpdates {
				break
			}
		}
	}
	pf.Updates = kept
}

// isPayloadCapPriorityPkg is used ONLY when >500 upgradable packages must be
// trimmed to fit the 256 KiB upload cap, so critical-candidate packages are
// retained while authoritative critical classification remains on the panel.
func isPayloadCapPriorityPkg(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(n, "linux-"),
		strings.HasPrefix(n, "openssh"),
		n == "openssl",
		strings.HasPrefix(n, "libssl"),
		n == "libc6",
		n == "musl",
		n == "sudo",
		n == "systemd",
		strings.HasPrefix(n, "systemd-"),
		n == "polkit",
		n == "polkitd",
		n == "policykit-1",
		strings.HasPrefix(n, "libpolkit-"):
		return true
	}
	return false
}

func parseRebootRequiredPkgs(content string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(content, "\n") {
		pkg := shared.SanitizeHealthField(line, 128)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, pkg)
		if len(out) >= healthMaxRebootPkgs {
			break
		}
	}
	return out
}

func parseAPTConfigUnattendedUpgrade(out string) string {
	val := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := aptPeriodicUnattendedRe.FindStringSubmatch(line)
		if m != nil {
			val = shared.SanitizeHealthField(m[1], 32)
		}
	}
	return val
}

// parseDebianInstalledLatestKernel extracts installed versioned linux-image-*
// releases from `dpkg-query -W -f=${Status}\t${Package}\t${Version}\n linux-image-*`
// and picks the highest release (preferring the running kernel's flavor suffix
// when multiple flavors are installed).
func parseDebianInstalledLatestKernel(out, runningKernel string) string {
	var all []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		if strings.TrimSpace(parts[0]) != "install ok installed" {
			continue
		}
		pkg := strings.TrimSpace(parts[1])
		if strings.HasSuffix(pkg, "-dbg") {
			continue
		}
		m := debianKernelPkgRe.FindStringSubmatch(pkg)
		if m == nil {
			continue
		}
		rel := shared.SanitizeHealthField(m[1], 96)
		if rel != "" && !seen[rel] {
			seen[rel] = true
			all = append(all, rel)
		}
	}
	if len(all) == 0 {
		return ""
	}
	runningFlavor := kernelFlavorSuffix(runningKernel)
	candidates := all
	if runningFlavor != "" {
		var sameFlavor []string
		for _, rel := range all {
			if kernelFlavorSuffix(rel) == runningFlavor {
				sameFlavor = append(sameFlavor, rel)
			}
		}
		if len(sameFlavor) > 0 {
			candidates = sameFlavor
		}
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if compareNumericVersion(c, best) > 0 {
			best = c
		}
	}
	return best
}

func kernelFlavorSuffix(rel string) string {
	// e.g. "6.8.0-49-generic" -> "generic", "6.1.0-27-cloud-amd64" -> "cloud-amd64"
	parts := strings.SplitN(strings.TrimSpace(rel), "-", 3)
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

func alpineKernelFlavor(runningKernel string) string {
	// e.g. "6.6.58-0-virt" -> "virt", "6.6.65-0-lts" -> "lts"
	parts := strings.Split(strings.TrimSpace(runningKernel), "-")
	if len(parts) < 3 {
		return ""
	}
	flavor := parts[len(parts)-1]
	for _, r := range flavor {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	return flavor
}

// parseAlpineInstalledKernel parses `apk list --installed linux-virt linux-lts`
// output (identical format in apk 2 and apk 3) and returns the installed kernel
// package name and version matching runningKernel's flavor when available.
func parseAlpineInstalledKernel(out, runningKernel string) (pkgName, version string) {
	wantPkg := ""
	if flavor := alpineKernelFlavor(runningKernel); flavor != "" {
		wantPkg = "linux-" + flavor
	}
	var fallbackPkg, fallbackVer string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		pkgVer := fields[0] // e.g. "linux-virt-6.6.58-r0"
		name, ver := splitAlpineKernelPkgVer(pkgVer)
		if name == "" || ver == "" {
			continue
		}
		if wantPkg != "" && name == wantPkg {
			return name, ver
		}
		if fallbackVer == "" || compareNumericVersion(ver, fallbackVer) > 0 {
			fallbackPkg, fallbackVer = name, ver
		}
	}
	return fallbackPkg, fallbackVer
}

func splitAlpineKernelPkgVer(pkgVer string) (name, ver string) {
	// Format: linux-<flavor>-<version>-r<rel> (e.g. linux-virt-6.6.58-r0)
	if !strings.HasPrefix(pkgVer, "linux-") {
		return "", ""
	}
	rest := strings.TrimPrefix(pkgVer, "linux-")
	idx := strings.IndexByte(rest, '-')
	if idx <= 0 || idx+1 >= len(rest) {
		return "", ""
	}
	flavor := rest[:idx]
	ver = rest[idx+1:]
	if len(ver) == 0 || ver[0] < '0' || ver[0] > '9' {
		return "", ""
	}
	return "linux-" + flavor, shared.SanitizeHealthField(ver, 64)
}

// compareNumericVersion compares dot/dash-separated version strings numerically
// where segments contain digits (suitable for kernel releases and pkg versions).
func compareNumericVersion(a, b string) int {
	toksA := splitVersionTokens(a)
	toksB := splitVersionTokens(b)
	n := len(toksA)
	if len(toksB) > n {
		n = len(toksB)
	}
	for i := 0; i < n; i++ {
		var sa, sb string
		if i < len(toksA) {
			sa = toksA[i]
		}
		if i < len(toksB) {
			sb = toksB[i]
		}
		if sa == sb {
			continue
		}
		na, errA := strconv.Atoi(sa)
		nb, errB := strconv.Atoi(sb)
		if errA == nil && errB == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if sa < sb {
			return -1
		}
		return 1
	}
	return 0
}

func splitVersionTokens(v string) []string {
	var out []string
	var cur strings.Builder
	curDigit := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '.' || c == '-' || c == '_' || c == '+' || c == '~' {
			flush()
			continue
		}
		isDigit := c >= '0' && c <= '9'
		if cur.Len() > 0 && isDigit != curDigit {
			flush()
		}
		curDigit = isDigit
		cur.WriteByte(c)
	}
	flush()
	return out
}
