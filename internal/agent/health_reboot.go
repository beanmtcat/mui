package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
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
	rebootReadinessCmdTimeout  = 5 * time.Second
	rebootReadinessCmdMaxBytes = 64 * 1024
	rebootMaxGrubCfgBytes      = 512 * 1024
	rebootMaxConfigFileBytes   = 128 * 1024
	rebootMaxUFWRulesBytes     = 256 * 1024
	rebootMaxFallbackKernels   = 20
	rebootMaxFstabMessages     = 5
	rebootMaxFstabNetMounts    = 20
	rebootMaxDpkgIssues        = 3
	rebootMaxSSHDErrors        = 3
	rebootMaxDockerContainers  = 20
	rebootMaxFailedUnits       = 10
)

var (
	findmntSummaryRe = regexp.MustCompile(`(\d+)\s+parse errors?,\s*(\d+)\s+errors?,\s*(\d+)\s+warnings?`)
	netplanDHCP4Re   = regexp.MustCompile(`(?i)\bdhcp4\s*:\s*(?:true|yes)\b`)
	netplanDHCP6Re   = regexp.MustCompile(`(?i)\bdhcp6\s*:\s*(?:true|yes)\b`)
)

func patchNeedsReboot(osFamily string, pf *shared.HealthPatchFacts) bool {
	if pf == nil || !pf.RebootChecked {
		return false
	}
	isAlpine := osFamily == "alpine" || pf.PackageManager == "apk"
	return pf.RebootRequiredFile || shared.IsInstalledKernelNewer(isAlpine, pf.RunningKernel, pf.LatestInstalledKernel)
}

func collectRebootReadinessFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, sshdGlobalOut string) {
	if facts == nil || facts.Patches == nil {
		return
	}
	r := &shared.HealthRebootReadinessFacts{
		Errors: map[string]string{},
	}
	facts.Patches.Readiness = r

	recordErr := func(key string, err error) {
		if err == nil {
			return
		}
		msg := shared.SanitizeHealthField(err.Error(), healthMaxErrorRunes)
		if msg == "" {
			msg = "collection failed"
		}
		r.Errors[key] = msg
	}

	isAlpine := facts.OSFamily == "alpine" || facts.Patches.PackageManager == "apk"

	// A. Boot
	collectRebootKernelFacts(env, facts.Patches, isAlpine, r, recordErr)
	collectRebootDiskFacts(env, r, recordErr)
	collectRebootGrubFacts(env, isAlpine, r, recordErr)
	collectRebootDpkgAudit(ctx, env, facts.Patches, isAlpine, r, recordErr)
	collectRebootFstabFacts(ctx, env, r, recordErr)

	// Shared OpenRC service list (parsed once when on OpenRC).
	var openrcServices map[string][]string
	var openrcOK bool
	if facts.InitSystem == "openrc" {
		openrcServices, openrcOK = collectOpenRCServices(ctx, env, recordErr)
	}

	// B. Remote access
	collectRebootSSHAccessFacts(ctx, env, facts, sshdGlobalOut, openrcServices, openrcOK, r, recordErr)
	collectRebootUFWFacts(env, facts, r, recordErr)
	collectRebootNetworkPersistence(ctx, env, r, recordErr)

	// C. Service recovery
	collectRebootServiceUnits(ctx, env, facts, openrcServices, openrcOK, r, recordErr)
	collectRebootDockerPolicies(facts, r)
	collectRebootFailedUnits(ctx, env, facts, r, recordErr)
	collectRebootUptime(env, r, recordErr)

	if len(r.Errors) == 0 {
		r.Errors = nil
	}
}

func readinessPathExists(env healthEnv, path string) bool {
	if env.StatExists(path) {
		return true
	}
	_, ok := env.StatSize(path)
	return ok
}

// 1 & 2. Target kernel completeness + fallback kernels.
func collectRebootKernelFacts(env healthEnv, pf *shared.HealthPatchFacts, isAlpine bool, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	if isAlpine {
		target := strings.TrimSpace(pf.LatestInstalledKernel)
		if target == "" {
			target = strings.TrimSpace(pf.RunningKernel)
		}
		r.TargetKernel = shared.SanitizeHealthField(target, 96)

		flavor := alpineKernelFlavor(pf.RunningKernel)
		if flavor == "" {
			for _, cand := range []string{"lts", "virt", "edge"} {
				if sz, ok := env.StatSize("/boot/vmlinuz-" + cand); ok && sz > 0 {
					flavor = cand
					break
				}
			}
		}
		r.TargetKernelFlavor = shared.SanitizeHealthField(flavor, 32)
		if flavor != "" {
			r.TargetKernelChecked = true
			vSz, vOK := env.StatSize("/boot/vmlinuz-" + flavor)
			r.TargetVmlinuzOK = vOK && vSz > 0
			iSz, iOK := env.StatSize("/boot/initramfs-" + flavor)
			r.TargetInitrdOK = iOK && iSz > 0
			r.TargetModulesDepOK = true
		}

		entries, err := env.ReadDir("/boot")
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				recordErr("boot_dir", err)
			}
			return
		}
		var fallbacks []string
		seen := map[string]bool{}
		for _, name := range entries {
			if !strings.HasPrefix(name, "vmlinuz-") {
				continue
			}
			fl := strings.TrimPrefix(name, "vmlinuz-")
			if fl == "" || fl == flavor || seen[fl] {
				continue
			}
			vSz, vOK := env.StatSize("/boot/vmlinuz-" + fl)
			iSz, iOK := env.StatSize("/boot/initramfs-" + fl)
			if vOK && vSz > 0 && iOK && iSz > 0 {
				seen[fl] = true
				fallbacks = append(fallbacks, shared.SanitizeHealthField(fl, 64))
			}
		}
		slices.Sort(fallbacks)
		if len(fallbacks) > rebootMaxFallbackKernels {
			fallbacks = fallbacks[:rebootMaxFallbackKernels]
		}
		r.FallbackKernels = fallbacks
		return
	}

	target := strings.TrimSpace(pf.LatestInstalledKernel)
	if target == "" {
		target = strings.TrimSpace(pf.RunningKernel)
	}
	r.TargetKernel = shared.SanitizeHealthField(target, 96)
	if target != "" {
		r.TargetKernelChecked = true
		vSz, vOK := env.StatSize("/boot/vmlinuz-" + target)
		r.TargetVmlinuzOK = vOK && vSz > 0
		iSz, iOK := env.StatSize("/boot/initrd.img-" + target)
		r.TargetInitrdOK = iOK && iSz > 0
		r.TargetModulesDepOK = readinessPathExists(env, "/lib/modules/"+target+"/modules.dep") ||
			readinessPathExists(env, "/usr/lib/modules/"+target+"/modules.dep")
	}

	entries, err := env.ReadDir("/boot")
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			recordErr("boot_dir", err)
		}
		return
	}
	var fallbacks []string
	seen := map[string]bool{}
	for _, name := range entries {
		if !strings.HasPrefix(name, "vmlinuz-") {
			continue
		}
		ver := strings.TrimPrefix(name, "vmlinuz-")
		if ver == "" || ver == target || seen[ver] {
			continue
		}
		vSz, vOK := env.StatSize("/boot/vmlinuz-" + ver)
		iSz, iOK := env.StatSize("/boot/initrd.img-" + ver)
		modOK := readinessPathExists(env, "/lib/modules/"+ver+"/modules.dep") ||
			readinessPathExists(env, "/usr/lib/modules/"+ver+"/modules.dep")
		if vOK && vSz > 0 && iOK && iSz > 0 && modOK {
			seen[ver] = true
			fallbacks = append(fallbacks, shared.SanitizeHealthField(ver, 96))
		}
	}
	slices.SortFunc(fallbacks, func(a, b string) int {
		return shared.CompareHealthVersions(b, a) // newest first
	})
	if len(fallbacks) > rebootMaxFallbackKernels {
		fallbacks = fallbacks[:rebootMaxFallbackKernels]
	}
	r.FallbackKernels = fallbacks
}

// 3. /boot and / free disk space.
func collectRebootDiskFacts(env healthEnv, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	rootFree, rootDev, rootErr := env.StatFSFree("/")
	if rootErr == nil {
		v := rootFree
		r.RootFreeBytes = &v
	} else {
		recordErr("disk_root", rootErr)
	}

	bootFree, bootDev, bootErr := env.StatFSFree("/boot")
	if bootErr == nil {
		v := bootFree
		r.BootFreeBytes = &v
		if rootErr == nil && bootDev != 0 && rootDev != 0 && bootDev == rootDev {
			r.BootSameAsRoot = true
		}
	} else if rootErr == nil {
		v := rootFree
		r.BootFreeBytes = &v
		r.BootSameAsRoot = true
	} else {
		recordErr("disk_boot", bootErr)
	}
}

// 4. GRUB boot configuration (/boot/grub/grub.cfg & /etc/default/grub).
func collectRebootGrubFacts(env healthEnv, isAlpine bool, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	grubPaths := []string{"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"}
	var grubRaw []byte
	var grubErr error
	foundAny := false
	for _, p := range grubPaths {
		raw, err := env.ReadRegularFileLimit(p, rebootMaxGrubCfgBytes+1)
		if err == nil {
			grubRaw = raw
			grubErr = nil
			foundAny = true
			break
		}
		if errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
			continue
		}
		grubErr = err
		foundAny = true
		break
	}
	if !foundAny {
		r.GrubCfgStatus = "missing"
	} else if grubErr != nil {
		r.GrubCfgStatus = "unreadable"
		recordErr("grub_cfg", grubErr)
	} else {
		targetTok := ""
		if isAlpine {
			if r.TargetKernelFlavor != "" {
				targetTok = "vmlinuz-" + r.TargetKernelFlavor
			}
		} else if r.TargetKernel != "" {
			targetTok = "vmlinuz-" + r.TargetKernel
		}
		hasTarget := targetTok != "" && strings.Contains(string(grubRaw), targetTok)
		if !hasTarget && len(grubRaw) > rebootMaxGrubCfgBytes {
			r.GrubCfgStatus = "unreadable"
			recordErr("grub_cfg", errors.New("grub.cfg 超过 512 KB 读取上限"))
		} else {
			r.GrubCfgStatus = "ok"
			r.GrubCfgHasTarget = &hasTarget
		}
	}

	// Parse /etc/default/grub and optional /etc/default/grub.d/*.cfg overrides.
	applyGrubDefault := func(content string) {
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = parseShellScalarValue(v)
			switch k {
			case "GRUB_DEFAULT":
				r.GrubDefault = shared.SanitizeHealthField(v, 64)
			case "GRUB_TIMEOUT":
				r.GrubTimeout = shared.SanitizeHealthField(v, 32)
			case "GRUB_TIMEOUT_STYLE":
				r.GrubTimeoutStyle = shared.SanitizeHealthField(strings.ToLower(v), 32)
			}
		}
	}
	if raw, err := env.ReadRegularFileLimit("/etc/default/grub", rebootMaxConfigFileBytes); err == nil {
		applyGrubDefault(string(raw))
	}
	if names, err := env.ReadDir("/etc/default/grub.d"); err == nil {
		slices.Sort(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".cfg") {
				continue
			}
			if raw, err := env.ReadRegularFileLimit(filepath.Join("/etc/default/grub.d", n), rebootMaxConfigFileBytes); err == nil {
				applyGrubDefault(string(raw))
			}
		}
	}
}

func parseShellScalarValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		if end := strings.IndexByte(s[1:], quote); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
		return strings.TrimSpace(s[1:])
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// 5. dpkg --audit (Debian/Ubuntu).
func collectRebootDpkgAudit(ctx context.Context, env healthEnv, pf *shared.HealthPatchFacts, isAlpine bool, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	if isAlpine || pf.PackageManager != "apt" {
		return
	}
	dpkgBin, err := env.LookPath("dpkg")
	if err != nil {
		return
	}
	out, _, runErr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 16*1024, nil, dpkgBin, "--audit")
	if runErr != nil && strings.Contains(runErr.Error(), "超时") {
		recordErr("dpkg_audit", runErr)
		return
	}
	r.DpkgAuditChecked = true
	lines := nonEmptySanitizedLines(out, rebootMaxDpkgIssues, 200)
	if len(lines) == 0 && runErr == nil {
		r.DpkgAuditClean = true
		return
	}
	r.DpkgAuditClean = false
	if len(lines) > 0 {
		r.DpkgAuditIssues = lines
	} else if runErr != nil {
		r.DpkgAuditIssues = []string{shared.SanitizeHealthField(runErr.Error(), 200)}
	}
}

// 6. fstab verification (findmnt --verify + network mounts without nofail/_netdev).
func collectRebootFstabFacts(ctx context.Context, env healthEnv, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	if findmntBin, err := env.LookPath("findmnt"); err == nil {
		out, _, runErr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 32*1024, nil, findmntBin, "--verify", "--tab-file", "/etc/fstab")
		if runErr != nil && strings.Contains(runErr.Error(), "超时") {
			recordErr("fstab_verify", runErr)
		} else {
			r.FstabVerifyChecked = true
			errs, errCount, warns, warnCount := parseFindmntVerify(out)
			if runErr != nil && errCount == 0 && len(errs) == 0 {
				fallback := nonEmptySanitizedLines(out, rebootMaxFstabMessages, 200)
				if len(fallback) == 0 {
					fallback = []string{shared.SanitizeHealthField(runErr.Error(), 200)}
				}
				errs = fallback
				errCount = len(fallback)
			}
			r.FstabErrors = errs
			r.FstabErrorCount = errCount
			r.FstabWarnings = warns
			r.FstabWarningCount = warnCount
		}
	}

	raw, err := env.ReadRegularFileLimit("/etc/fstab", rebootMaxConfigFileBytes)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !os.IsNotExist(err) {
			recordErr("fstab_read", err)
		}
		return
	}
	r.FstabChecked = true
	r.FstabNetNoFail = parseFstabNetMountsWithoutNoFail(string(raw))
}

func parseFindmntVerify(out string) (errs []string, errCount int, warns []string, warnCount int) {
	heading := ""
	for _, rawLine := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if m := findmntSummaryRe.FindStringSubmatch(trimmed); m != nil {
			pErr, _ := strconv.Atoi(m[1])
			eCnt, _ := strconv.Atoi(m[2])
			wCnt, _ := strconv.Atoi(m[3])
			if pErr+eCnt > errCount {
				errCount = pErr + eCnt
			}
			if wCnt > warnCount {
				warnCount = wCnt
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[E]") || strings.Contains(trimmed, " [E] ") {
			errCount++
			if len(errs) < rebootMaxFstabMessages {
				msg := trimmed
				if heading != "" && !strings.HasPrefix(msg, heading) {
					msg = heading + ": " + msg
				}
				errs = append(errs, shared.SanitizeHealthField(msg, 200))
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[W]") || strings.Contains(trimmed, " [W] ") {
			warnCount++
			if len(warns) < rebootMaxFstabMessages {
				msg := trimmed
				if heading != "" && !strings.HasPrefix(msg, heading) {
					msg = heading + ": " + msg
				}
				warns = append(warns, shared.SanitizeHealthField(msg, 200))
			}
			continue
		}
		// Non-indented target/line heading, e.g. "/boot/efi" or "/etc/fstab: parse error at line 7 -- ignore".
		if strings.Contains(strings.ToLower(trimmed), "parse error") {
			errCount++
			if len(errs) < rebootMaxFstabMessages {
				errs = append(errs, shared.SanitizeHealthField(trimmed, 200))
			}
			continue
		}
		if len(rawLine) > 0 && rawLine[0] != ' ' && rawLine[0] != '\t' {
			heading = trimmed
		}
	}
	if len(errs) > errCount {
		errCount = len(errs)
	}
	if len(warns) > warnCount {
		warnCount = len(warns)
	}
	return errs, errCount, warns, warnCount
}

func parseFstabNetMountsWithoutNoFail(content string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mountPoint := fields[1]
		fsType := strings.ToLower(fields[2])
		switch fsType {
		case "nfs", "nfs4", "cifs", "smb3", "sshfs", "fuse.sshfs":
		default:
			continue
		}
		hasSafeOpt := false
		for _, opt := range strings.Split(fields[3], ",") {
			o := strings.ToLower(strings.TrimSpace(opt))
			if o == "nofail" || o == "_netdev" {
				hasSafeOpt = true
				break
			}
		}
		if !hasSafeOpt {
			entry := shared.SanitizeHealthField(fmt.Sprintf("%s (%s)", mountPoint, fsType), 160)
			if entry != "" && !seen[entry] {
				seen[entry] = true
				out = append(out, entry)
				if len(out) >= rebootMaxFstabNetMounts {
					break
				}
			}
		}
	}
	return out
}

func collectOpenRCServices(ctx context.Context, env healthEnv, recordErr func(string, error)) (map[string][]string, bool) {
	rcUpdateBin, err := env.LookPath("rc-update")
	if err != nil {
		recordErr("openrc", err)
		return nil, false
	}
	out, _, runErr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 32*1024, nil, rcUpdateBin, "show")
	if runErr != nil {
		recordErr("openrc", runErr)
		return nil, false
	}
	res := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		left, right, ok := strings.Cut(line, "|")
		if !ok {
			continue
		}
		svc := strings.TrimSpace(left)
		if svc == "" {
			continue
		}
		levels := strings.Fields(strings.ToLower(right))
		res[svc] = levels
	}
	return res, true
}

func openRCEnabledInBootOrDefault(services map[string][]string, name string) bool {
	for _, lvl := range services[name] {
		if lvl == "default" || lvl == "boot" {
			return true
		}
	}
	return false
}

func querySystemdUnitEnabled(ctx context.Context, env healthEnv, systemctlBin, unit string) (string, error) {
	out, _, err := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 4096, nil, systemctlBin, "is-enabled", unit)
	if err != nil && strings.Contains(err.Error(), "超时") {
		return "unknown", err
	}
	combined := strings.ToLower(out)
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	if strings.Contains(combined, "no such file or directory") || strings.Contains(combined, "could not be found") {
		return "not-found", nil
	}
	first := strings.ToLower(firstTrimmedLine(out))
	switch first {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias",
		"masked", "masked-runtime", "static", "indirect", "disabled",
		"generated", "transient", "not-found":
		return first, nil
	}
	if err == nil && first != "" {
		return shared.SanitizeHealthField(first, 32), nil
	}
	return "unknown", nil
}

// 7, 8, 9. SSH boot auto-start, sshd -t syntax check, and boot listening ports.
func collectRebootSSHAccessFacts(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	sshdGlobalOut string,
	openrcServices map[string][]string,
	openrcOK bool,
	r *shared.HealthRebootReadinessFacts,
	recordErr func(string, error),
) {
	sshdPorts := parseSSHDPorts(sshdGlobalOut)
	if len(sshdPorts) > 0 {
		r.SSHDPorts = sshdPorts
	}

	// 7. Boot auto-start
	var activeSocketUnit string
	switch facts.InitSystem {
	case "systemd":
		if systemctlBin, err := env.LookPath("systemctl"); err == nil {
			r.SSHAutoStartChecked = true
			for _, unit := range []string{"ssh.service", "sshd.service", "ssh.socket", "sshd.socket"} {
				state, uerr := querySystemdUnitEnabled(ctx, env, systemctlBin, unit)
				if uerr != nil {
					recordErr("ssh_units", uerr)
				}
				r.SSHUnits = append(r.SSHUnits, shared.HealthUnitState{Name: unit, State: state})
				if state == "enabled" && (unit == "ssh.socket" || unit == "sshd.socket") && activeSocketUnit == "" {
					activeSocketUnit = unit
				}
			}
			if activeSocketUnit != "" {
				r.SSHSocketActivated = true
				r.SSHSocketPorts = collectSystemdSocketPorts(ctx, env, systemctlBin, activeSocketUnit)
				r.SSHSocketGenerated = hasSSHDSocketGenerator(env, activeSocketUnit)
			}
		} else {
			recordErr("ssh_units", err)
		}
	case "openrc":
		if openrcOK {
			r.SSHAutoStartChecked = true
			state := "disabled"
			if openRCEnabledInBootOrDefault(openrcServices, "sshd") {
				state = "enabled"
			} else if !readinessPathExists(env, "/etc/init.d/sshd") {
				state = "not-found"
			}
			r.SSHUnits = []shared.HealthUnitState{{Name: "sshd", State: state}}
		}
	}

	// 8. sshd -t syntax check
	if sshdBin, err := env.LookPath("sshd"); err == nil {
		out, _, runErr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 16*1024, nil, sshdBin, "-t")
		if runErr != nil && strings.Contains(runErr.Error(), "超时") {
			recordErr("sshd_test", runErr)
		} else {
			r.SSHDTestChecked = true
			if runErr == nil {
				r.SSHDTestOK = true
			} else {
				r.SSHDTestOK = false
				lines := nonEmptySanitizedLines(out, rebootMaxSSHDErrors, 200)
				if len(lines) == 0 {
					lines = []string{shared.SanitizeHealthField(runErr.Error(), 200)}
				}
				r.SSHDTestErrors = lines
			}
		}
	} else {
		recordErr("sshd_test", err)
	}

	// 9. Boot SSH listening ports
	switch {
	case r.SSHSocketActivated && r.SSHSocketGenerated && len(sshdPorts) > 0:
		// Under sshd-socket-generator (e.g. Ubuntu 24.04), reboot regenerates
		// ssh.socket ListenStream from sshd_config (sshd -T).
		r.SSHPorts = sshdPorts
		if len(r.SSHSocketPorts) > 0 && !slices.Equal(sshdPorts, r.SSHSocketPorts) {
			r.SSHPortMismatch = true
		}
	case r.SSHSocketActivated && len(r.SSHSocketPorts) > 0:
		r.SSHPorts = r.SSHSocketPorts
	case len(sshdPorts) > 0:
		r.SSHPorts = sshdPorts
	case facts.SSH != nil && facts.SSH.Installed && facts.Errors["ssh"] == "":
		r.SSHPorts = []int{22}
	}
}

func hasSSHDSocketGenerator(env healthEnv, unit string) bool {
	dir := filepath.Join("/run/systemd/generator", unit+".d")
	names, err := env.ReadDir(dir)
	if err != nil {
		return false
	}
	slices.Sort(names)
	for _, n := range names {
		if n == "" || strings.HasPrefix(n, ".") {
			continue
		}
		raw, rerr := env.ReadRegularFileLimit(filepath.Join(dir, n), 32*1024)
		if rerr != nil {
			continue
		}
		if strings.Contains(string(raw), "sshd-socket-generator") {
			return true
		}
	}
	return false
}

func parseSSHDPorts(sshdOut string) []int {
	seen := map[int]bool{}
	var ports []int
	for _, line := range strings.Split(sshdOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		p, err := strconv.Atoi(fields[1])
		if err == nil && p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return ports
}

func collectSystemdSocketPorts(ctx context.Context, env healthEnv, systemctlBin, unit string) []int {
	if out, _, err := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 16*1024, nil, systemctlBin, "show", unit, "-p", "Listen"); err == nil {
		if ports := parseSystemdListenOutput(out); len(ports) > 0 {
			return ports
		}
	}
	// Fallback: read systemd generator / drop-in ListenStream directives.
	var files []string
	for _, dir := range []string{
		filepath.Join("/run/systemd/generator", unit+".d"),
		filepath.Join("/etc/systemd/system", unit+".d"),
	} {
		names, err := env.ReadDir(dir)
		if err != nil {
			continue
		}
		slices.Sort(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				files = append(files, filepath.Join(dir, n))
			}
		}
	}
	var streams []string
	for _, p := range files {
		raw, err := env.ReadRegularFileLimit(p, 32*1024)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(k) != "ListenStream" {
				continue
			}
			v = strings.TrimSpace(v)
			if v == "" {
				streams = nil // systemd reset semantics
				continue
			}
			streams = append(streams, v)
		}
	}
	return extractPortsFromListenSpecs(streams)
}

func parseSystemdListenOutput(out string) []int {
	var specs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Listen=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "Listen="))
		if idx := strings.LastIndex(val, " ("); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		if val != "" {
			specs = append(specs, val)
		}
	}
	return extractPortsFromListenSpecs(specs)
}

func extractPortsFromListenSpecs(specs []string) []int {
	seen := map[int]bool{}
	var ports []int
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "@") {
			continue
		}
		var portStr string
		if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
			portStr = s[idx+1:]
		} else {
			portStr = s
		}
		p, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err == nil && p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return ports
}

// 10. Boot-time UFW configuration and user.rules / user6.rules SSH port coverage.
func collectRebootUFWFacts(env healthEnv, facts *shared.HealthFacts, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	if facts.Exposure != nil {
		r.UFWCurrentStatus = shared.SanitizeHealthField(facts.Exposure.UFWStatus, 32)
		r.UFWDefaultIncoming = shared.SanitizeHealthField(facts.Exposure.UFWDefaultIncoming, 32)
	}
	confRaw, err := env.ReadRegularFileLimit("/etc/ufw/ufw.conf", 32*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
			r.UFWBootChecked = true
			r.UFWBootEnabled = false
			return
		}
		recordErr("ufw_boot", err)
		return
	}
	r.UFWBootChecked = true
	r.UFWBootEnabled = parseUFWConfEnabled(string(confRaw))

	if r.UFWDefaultIncoming == "" {
		if defRaw, derr := env.ReadRegularFileLimit("/etc/default/ufw", 32*1024); derr == nil {
			r.UFWDefaultIncoming = parseDefaultUFWInputPolicy(string(defRaw))
		}
	}

	if !r.UFWBootEnabled {
		return
	}
	if r.UFWCurrentStatus == "inactive" {
		r.UFWInactiveNow = true
	}

	var rulesContents []string
	var readErrs []string
	for _, path := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules"} {
		raw, rerr := env.ReadRegularFileLimit(path, rebootMaxUFWRulesBytes)
		if rerr == nil {
			rulesContents = append(rulesContents, string(raw))
			continue
		}
		if errors.Is(rerr, fs.ErrNotExist) || os.IsNotExist(rerr) {
			continue
		}
		readErrs = append(readErrs, fmt.Sprintf("%s: %s", path, classifyAPTConfReadError(rerr)))
	}
	if len(rulesContents) == 0 && len(readErrs) > 0 {
		r.UFWRulesReadError = shared.SanitizeHealthField(strings.Join(readErrs, "; "), 200)
		recordErr("ufw_rules", errors.New(r.UFWRulesReadError))
		return
	}
	if len(readErrs) > 0 {
		r.UFWRulesReadError = shared.SanitizeHealthField(strings.Join(readErrs, "; "), 200)
	}

	for _, port := range r.SSHPorts {
		allowed := false
		for _, content := range rulesContents {
			if ufwUserRulesAllowsTCPPort(content, port) {
				allowed = true
				break
			}
		}
		if allowed {
			r.UFWAllowedSSHPorts = append(r.UFWAllowedSSHPorts, port)
		} else {
			r.UFWMissingSSHPorts = append(r.UFWMissingSSHPorts, port)
		}
	}
}

func parseUFWConfEnabled(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "ENABLED") {
			return strings.EqualFold(parseShellScalarValue(v), "yes")
		}
	}
	return false
}

func parseDefaultUFWInputPolicy(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "DEFAULT_INPUT_POLICY") {
			switch strings.ToUpper(parseShellScalarValue(v)) {
			case "DROP":
				return "deny"
			case "REJECT":
				return "reject"
			case "ACCEPT":
				return "allow"
			}
		}
	}
	return ""
}

// ufwUserRulesAllowsTCPPort parses /etc/ufw/user.rules or user6.rules and
// reports whether ufw-user-input / ufw6-user-input has a TCP ACCEPT or LIMIT
// rule permitting port (regardless of source restriction, honoring earlier
// unconditional DROP/REJECT rules for the same port).
func ufwUserRulesAllowsTCPPort(content string, port int) bool {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "-A ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		chain := fields[1]
		if chain != "ufw-user-input" && chain != "ufw6-user-input" {
			continue
		}
		var proto, target, dportSpec string
		negProto, negDport, hasSource := false, false, false
		for i := 2; i < len(fields); i++ {
			tok := fields[i]
			neg := false
			if tok == "!" && i+1 < len(fields) {
				neg = true
				i++
				tok = fields[i]
			}
			switch tok {
			case "-p", "--protocol":
				if i+1 < len(fields) {
					i++
					proto = strings.ToLower(fields[i])
					negProto = neg
				}
			case "-j", "--jump":
				if i+1 < len(fields) {
					i++
					target = fields[i]
				}
			case "--dport", "--dports":
				if i+1 < len(fields) {
					i++
					dportSpec = fields[i]
					negDport = neg
				}
			case "-s", "--source":
				if i+1 < len(fields) {
					i++
					if fields[i] != "0.0.0.0/0" && fields[i] != "::/0" {
						hasSource = true
					}
				}
			}
		}
		if negProto || negDport {
			continue
		}
		if proto != "" && proto != "tcp" && proto != "all" {
			continue
		}
		portMatches := dportSpec == "" || iptablesPortSpecMatches(dportSpec, port)
		if !portMatches {
			continue
		}
		switch target {
		case "ACCEPT", "ufw-user-limit-accept", "ufw6-user-limit-accept":
			return true
		case "DROP", "REJECT", "ufw-user-deny", "ufw6-user-deny":
			// An earlier unconditional deny/reject for this port shadows later allows.
			if !hasSource {
				return false
			}
		}
	}
	return false
}

func iptablesPortSpecMatches(spec string, port int) bool {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, hasColon := strings.Cut(part, ":"); hasColon {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err == nil && p == port {
			return true
		}
	}
	return false
}

// 11. Network configuration persistence.
func collectRebootNetworkPersistence(ctx context.Context, env healthEnv, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	iface, routeSrc4, routeSrc6 := detectDefaultRouteInterface(ctx, env)
	if iface == "" {
		return
	}
	r.NetChecked = true
	r.NetDefaultIface = shared.SanitizeHealthField(iface, 32)

	ipv4, ipv6 := detectInterfaceGlobalIPs(ctx, env, iface)
	if ipv4 == "" {
		ipv4 = routeSrc4
	}
	if ipv6 == "" {
		ipv6 = routeSrc6
	}
	r.NetPrimaryIPv4 = shared.SanitizeHealthField(ipv4, 64)
	r.NetPrimaryIPv6 = shared.SanitizeHealthField(ipv6, 64)

	if src := findNetworkPersistenceSource(env, iface, ipv4, ipv6); src != "" {
		r.NetPersisted = true
		r.NetPersistSource = shared.SanitizeHealthField(src, 160)
	}
}

func detectDefaultRouteInterface(ctx context.Context, env healthEnv) (iface, src4, src6 string) {
	if ipBin, err := env.LookPath("ip"); err == nil {
		if out, _, rerr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 8192, nil, ipBin, "-4", "route", "show", "default"); rerr == nil {
			if dev, src := parseIPDefaultRoute(out); dev != "" {
				return dev, src, ""
			}
		}
		if out, _, rerr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 8192, nil, ipBin, "-6", "route", "show", "default"); rerr == nil {
			if dev, src := parseIPDefaultRoute(out); dev != "" {
				return dev, "", src
			}
		}
	}
	// Fallback: /proc/net/route
	if raw, err := env.ReadFile("/proc/net/route"); err == nil {
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "00000000" {
				return fields[0], "", ""
			}
		}
	}
	return "", "", ""
}

func parseIPDefaultRoute(out string) (dev, src string) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				dev = fields[i+1]
				i++
			case "src":
				src = fields[i+1]
				i++
			}
		}
		if dev != "" {
			return dev, src
		}
	}
	return "", ""
}

func detectInterfaceGlobalIPs(ctx context.Context, env healthEnv, iface string) (ipv4, ipv6 string) {
	ipBin, err := env.LookPath("ip")
	if err != nil {
		return "", ""
	}
	if out, _, rerr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 8192, nil, ipBin, "-4", "-o", "addr", "show", "dev", iface, "scope", "global"); rerr == nil {
		ipv4 = parseIPAddrShowFirst(out, false)
	}
	if out, _, rerr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 8192, nil, ipBin, "-6", "-o", "addr", "show", "dev", iface, "scope", "global"); rerr == nil {
		ipv6 = parseIPAddrShowFirst(out, true)
	}
	return ipv4, ipv6
}

func parseIPAddrShowFirst(out string, v6 bool) string {
	want := "inet"
	if v6 {
		want = "inet6"
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != want {
				continue
			}
			addrStr, _, _ := strings.Cut(fields[i+1], "/")
			addr, err := netip.ParseAddr(addrStr)
			if err != nil || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			return addr.String()
		}
	}
	return ""
}

func findNetworkPersistenceSource(env healthEnv, iface, ipv4, ipv6 string) string {
	// 1. /etc/netplan/*.yaml / *.yml
	if names, err := env.ReadDir("/etc/netplan"); err == nil {
		slices.Sort(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".yaml") && !strings.HasSuffix(n, ".yml") {
				continue
			}
			p := filepath.Join("/etc/netplan", n)
			raw, rerr := env.ReadRegularFileLimit(p, rebootMaxConfigFileBytes)
			if rerr != nil {
				continue
			}
			if netplanMatchesInterface(string(raw), iface, ipv4, ipv6) {
				return p
			}
		}
	}

	// 2. /etc/network/interfaces and /etc/network/interfaces.d/*
	if raw, err := env.ReadRegularFileLimit("/etc/network/interfaces", rebootMaxConfigFileBytes); err == nil {
		if interfacesFileMatchesIface(string(raw), iface) {
			return "/etc/network/interfaces"
		}
	}
	if names, err := env.ReadDir("/etc/network/interfaces.d"); err == nil {
		slices.Sort(names)
		for _, n := range names {
			if n == "" || strings.HasPrefix(n, ".") {
				continue
			}
			p := filepath.Join("/etc/network/interfaces.d", n)
			raw, rerr := env.ReadRegularFileLimit(p, rebootMaxConfigFileBytes)
			if rerr == nil && interfacesFileMatchesIface(string(raw), iface) {
				return p
			}
		}
	}

	// 3. /etc/systemd/network/*.network
	if names, err := env.ReadDir("/etc/systemd/network"); err == nil {
		slices.Sort(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".network") {
				continue
			}
			p := filepath.Join("/etc/systemd/network", n)
			raw, rerr := env.ReadRegularFileLimit(p, rebootMaxConfigFileBytes)
			if rerr == nil && systemdNetworkMatchesIface(string(raw), iface) {
				return p
			}
		}
	}

	// 4. cloud-init network config (must not be disabled)
	if !cloudInitNetworkDisabled(env) {
		if readinessPathExists(env, "/var/lib/cloud/instance/network-config.json") {
			return "/var/lib/cloud/instance/network-config.json"
		}
		if names, err := env.ReadDir("/etc/cloud/cloud.cfg.d"); err == nil {
			slices.Sort(names)
			for _, n := range names {
				if !strings.HasSuffix(n, ".cfg") {
					continue
				}
				p := filepath.Join("/etc/cloud/cloud.cfg.d", n)
				raw, rerr := env.ReadRegularFileLimit(p, 64*1024)
				if rerr != nil {
					continue
				}
				clean := stripHashComments(string(raw))
				lower := strings.ToLower(clean)
				if strings.Contains(lower, "network:") && !strings.Contains(lower, "config: disabled") {
					return p
				}
			}
		}
	}

	return ""
}

func stripHashComments(content string) string {
	var b strings.Builder
	for _, line := range strings.Split(content, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func netplanMatchesInterface(content, iface, ipv4, ipv6 string) bool {
	clean := stripHashComments(content)
	if clean == "" {
		return false
	}
	if netplanDHCP4Re.MatchString(clean) {
		return true
	}
	if ipv4 == "" && ipv6 != "" && netplanDHCP6Re.MatchString(clean) {
		return true
	}
	if ipv4 != "" && containsAddressToken(clean, ipv4) {
		return true
	}
	if ipv6 != "" && containsAddressToken(clean, ipv6) {
		return true
	}
	for _, line := range strings.Split(clean, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == iface+":" || strings.HasPrefix(trimmed, iface+": ") {
			return true
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && strings.TrimSpace(k) == "name" {
			pat := strings.Trim(strings.TrimSpace(v), `"'`)
			if pat == iface {
				return true
			}
			if pat != "" {
				if matched, err := filepath.Match(pat, iface); err == nil && matched {
					return true
				}
			}
		}
	}
	return false
}

func containsAddressToken(content, ip string) bool {
	if ip == "" {
		return false
	}
	idx := 0
	for {
		pos := strings.Index(content[idx:], ip)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(ip)
		prevOK := start == 0 || !isAddrChar(content[start-1])
		nextOK := end == len(content) || !isAddrChar(content[end])
		if prevOK && nextOK {
			return true
		}
		idx = start + len(ip)
	}
}

func isAddrChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':'
}

func interfacesFileMatchesIface(content, iface string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "iface" && fields[1] == iface {
			return true
		}
	}
	return false
}

func systemdNetworkMatchesIface(content, iface string) bool {
	inMatch := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inMatch = strings.EqualFold(line, "[Match]")
			continue
		}
		if !inMatch {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "Name") {
			continue
		}
		for _, pat := range strings.Fields(v) {
			if pat == iface {
				return true
			}
			if matched, err := filepath.Match(pat, iface); err == nil && matched {
				return true
			}
		}
	}
	return false
}

func cloudInitNetworkDisabled(env healthEnv) bool {
	names, err := env.ReadDir("/etc/cloud/cloud.cfg.d")
	if err != nil {
		return false
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".cfg") {
			continue
		}
		raw, rerr := env.ReadRegularFileLimit(filepath.Join("/etc/cloud/cloud.cfg.d", n), 16*1024)
		if rerr != nil {
			continue
		}
		lower := strings.ToLower(stripHashComments(string(raw)))
		if strings.Contains(lower, "config: disabled") && strings.Contains(lower, "network:") {
			return true
		}
	}
	return false
}

// 12. Boot auto-start for MUI services and Docker.
func collectRebootServiceUnits(
	ctx context.Context,
	env healthEnv,
	facts *shared.HealthFacts,
	openrcServices map[string][]string,
	openrcOK bool,
	r *shared.HealthRebootReadinessFacts,
	recordErr func(string, error),
) {
	dockerInstalled := facts.Docker != nil && facts.Docker.DockerPresent

	switch facts.InitSystem {
	case "systemd":
		systemctlBin, err := env.LookPath("systemctl")
		if err != nil {
			recordErr("service_units", err)
			return
		}
		r.ServiceUnitsChecked = true
		required := []string{"mui-agent.service", "mui-agent-helper.service"}
		for _, unit := range required {
			state, uerr := querySystemdUnitEnabled(ctx, env, systemctlBin, unit)
			if uerr != nil {
				recordErr("service_units", uerr)
			}
			r.ServiceUnits = append(r.ServiceUnits, shared.HealthUnitState{Name: unit, State: state})
		}
		// Optional MUI services (only recorded when installed on this host).
		for _, unit := range []string{"mui-sing-box.service", "mui-core.service", "mui-forward.service"} {
			state, uerr := querySystemdUnitEnabled(ctx, env, systemctlBin, unit)
			if uerr != nil {
				recordErr("service_units", uerr)
				continue
			}
			if state == "not-found" {
				continue
			}
			r.ServiceUnits = append(r.ServiceUnits, shared.HealthUnitState{Name: unit, State: state})
		}
		// Docker service (only when Docker is installed/present).
		if dockerInstalled ||
			readinessPathExists(env, "/lib/systemd/system/docker.service") ||
			readinessPathExists(env, "/usr/lib/systemd/system/docker.service") ||
			readinessPathExists(env, "/etc/systemd/system/docker.service") {
			state, uerr := querySystemdUnitEnabled(ctx, env, systemctlBin, "docker.service")
			if uerr != nil {
				recordErr("service_units", uerr)
			} else if state != "not-found" || dockerInstalled {
				r.ServiceUnits = append(r.ServiceUnits, shared.HealthUnitState{Name: "docker.service", State: state})
			}
		}

	case "openrc":
		if !openrcOK {
			return
		}
		r.ServiceUnitsChecked = true
		addOpenRC := func(name string, required bool) {
			enabled := openRCEnabledInBootOrDefault(openrcServices, name)
			installed := enabled || readinessPathExists(env, "/etc/init.d/"+name)
			if !required && !installed {
				return
			}
			state := "disabled"
			if enabled {
				state = "enabled"
			} else if !installed {
				state = "not-found"
			}
			r.ServiceUnits = append(r.ServiceUnits, shared.HealthUnitState{Name: name, State: state})
		}
		addOpenRC("mui-agent", true)
		addOpenRC("mui-agent-helper", true)
		addOpenRC("mui-sing-box", false)
		addOpenRC("mui-core", false)
		addOpenRC("mui-forward", false)
		if dockerInstalled || readinessPathExists(env, "/etc/init.d/docker") {
			addOpenRC("docker", dockerInstalled)
		}
	}
}

// 13. Docker running container restart policies.
func collectRebootDockerPolicies(facts *shared.HealthFacts, r *shared.HealthRebootReadinessFacts) {
	if facts.Docker == nil || !facts.Docker.DockerPresent {
		return
	}
	r.DockerChecked = true
	r.DockerRunningTotal = len(facts.Docker.Containers)
	var noRestart, onFailure []string
	for _, c := range facts.Docker.Containers {
		if c.InspectError != "" {
			continue
		}
		name := shared.SanitizeHealthField(c.Name, 128)
		if name == "" {
			name = shared.SanitizeHealthField(c.ID, 12)
		}
		switch strings.ToLower(strings.TrimSpace(c.RestartPolicy)) {
		case "", "no":
			noRestart = append(noRestart, name)
		case "on-failure":
			onFailure = append(onFailure, name)
		}
	}
	slices.Sort(noRestart)
	slices.Sort(onFailure)
	r.DockerNoRestartTotal = len(noRestart)
	r.DockerOnFailureTotal = len(onFailure)
	if len(noRestart) > rebootMaxDockerContainers {
		noRestart = noRestart[:rebootMaxDockerContainers]
	}
	if len(onFailure) > rebootMaxDockerContainers {
		onFailure = onFailure[:rebootMaxDockerContainers]
	}
	r.DockerNoRestart = noRestart
	r.DockerOnFailure = onFailure
}

// 14. Currently failed systemd units (informational only).
func collectRebootFailedUnits(ctx context.Context, env healthEnv, facts *shared.HealthFacts, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	if facts.InitSystem != "systemd" {
		return
	}
	systemctlBin, err := env.LookPath("systemctl")
	if err != nil {
		return
	}
	out, _, runErr := env.RunWithLimit(ctx, rebootReadinessCmdTimeout, 32*1024, nil, systemctlBin, "--failed", "--no-legend")
	if runErr != nil && strings.Contains(runErr.Error(), "超时") {
		recordErr("failed_units", runErr)
		return
	}
	r.FailedUnitsChecked = true
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		if (unit == "●" || unit == "*" || unit == "×") && len(fields) >= 2 {
			unit = fields[1]
		}
		unit = shared.SanitizeHealthField(unit, 96)
		if unit == "" || seen[unit] {
			continue
		}
		seen[unit] = true
		r.FailedUnitsTotal++
		if len(r.FailedUnits) < rebootMaxFailedUnits {
			r.FailedUnits = append(r.FailedUnits, unit)
		}
	}
}

// 15. Uptime and boot time (/proc/uptime).
func collectRebootUptime(env healthEnv, r *shared.HealthRebootReadinessFacts, recordErr func(string, error)) {
	raw, err := env.ReadFile("/proc/uptime")
	if err != nil {
		recordErr("uptime", err)
		return
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) == 0 {
		return
	}
	secsFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secsFloat < 0 {
		return
	}
	sec := int64(secsFloat)
	r.UptimeSeconds = &sec
	booted := env.Now().UTC().Add(-time.Duration(sec) * time.Second)
	r.BootedAt = &booted
}

func nonEmptySanitizedLines(out string, maxLines, maxRunes int) []string {
	var res []string
	for _, line := range strings.Split(out, "\n") {
		clean := shared.SanitizeHealthField(line, maxRunes)
		if clean == "" {
			continue
		}
		res = append(res, clean)
		if len(res) >= maxLines {
			break
		}
	}
	return res
}
