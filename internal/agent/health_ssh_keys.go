package agent

import (
	"crypto/rsa"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"mui/internal/shared"
)

const (
	healthMaxAuthorizedKeyFileBytes = 64 * 1024
	healthMaxAuthorizedKeys         = 500
	healthMaxIncompleteKeyFiles     = 50
	healthMaxKeyCommentRunes        = 64
	healthMaxKeyPathRunes           = 256
)

// healthKeyFileRead describes the outcome of opening, fstat'ing, and reading
// up to 64 KiB of one authorized_keys candidate path.
type healthKeyFileRead struct {
	Data       []byte
	Size       int64
	Oversized  bool
	Missing    bool
	NotRegular bool
	ErrorKind  string
}

var defaultAuthorizedKeysFiles = []string{
	".ssh/authorized_keys",
	".ssh/authorized_keys2",
}

// knownSSHKeyOptionNames restricts reported option tokens to canonical OpenSSH
// option names only — option values (such as command="..." arguments) are never
// included so untrusted file content cannot leak into the report.
var knownSSHKeyOptionNames = map[string]string{
	"command":             "command=",
	"from":                "from=",
	"environment":         "environment=",
	"permitopen":          "permitopen=",
	"permitlisten":        "permitlisten=",
	"principals":          "principals=",
	"tunnel":              "tunnel=",
	"expiry-time":         "expiry-time=",
	"restrict":            "restrict",
	"cert-authority":      "cert-authority",
	"no-port-forwarding":  "no-port-forwarding",
	"no-agent-forwarding": "no-agent-forwarding",
	"no-x11-forwarding":   "no-x11-forwarding",
	"no-pty":              "no-pty",
	"no-user-rc":          "no-user-rc",
	"port-forwarding":     "port-forwarding",
	"agent-forwarding":    "agent-forwarding",
	"x11-forwarding":      "x11-forwarding",
	"pty":                 "pty",
	"user-rc":             "user-rc",
	"verify-required":     "verify-required",
	"no-touch-required":   "no-touch-required",
}

type passwdAuditAccount struct {
	RawName string
	Name    string
	UID     string
	Home    string
	Shell   string
	IsRoot  bool
}

// parseSSHDAuthorizedKeysFile parses the multi-token `authorizedkeysfile` line
// from `sshd -T` output (for example:
// `authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2`).
// Returns (paths, found). If `authorizedkeysfile none` is configured, returns
// (nil, true). Preserves path casing.
func parseSSHDAuthorizedKeysFile(out string) ([]string, bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "authorizedkeysfile") {
			continue
		}
		if len(fields) == 2 && strings.EqualFold(fields[1], "none") {
			return nil, true
		}
		var paths []string
		for _, raw := range fields[1:] {
			p := shared.SanitizeHealthField(raw, 256)
			if p == "" || strings.EqualFold(p, "none") {
				continue
			}
			paths = append(paths, p)
		}
		return paths, true
	}
	return nil, false
}

// parseSSHDAuthorizedKeysCommand reports whether `sshd -T` configures a
// non-"none" AuthorizedKeysCommand.
func parseSSHDAuthorizedKeysCommand(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "authorizedkeyscommand") {
			continue
		}
		val := strings.TrimSpace(fields[1])
		return val != "" && !strings.EqualFold(val, "none")
	}
	return false
}

// expandAuthorizedKeysPath expands OpenSSH tokens (%h, %u, %U, %%) in a single
// pass and resolves relative paths against the user's home directory.
func expandAuthorizedKeysPath(pattern, rawUser, uid, home string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '%' && i+1 < len(pattern) {
			i++
			switch pattern[i] {
			case '%':
				b.WriteByte('%')
			case 'h':
				b.WriteString(home)
			case 'u':
				b.WriteString(rawUser)
			case 'U':
				b.WriteString(uid)
			default:
				b.WriteByte('%')
				b.WriteByte(pattern[i])
			}
			continue
		}
		b.WriteByte(pattern[i])
	}
	p := strings.TrimSpace(b.String())
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if home == "" {
			return ""
		}
		p = filepath.Join(home, p)
	}
	return filepath.Clean(p)
}

func parsePasswdAuditAccounts(content string) []passwdAuditAccount {
	var out []passwdAuditAccount
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		rawName := fields[0]
		uid := strings.TrimSpace(fields[2])
		home := fields[5]
		shell := shared.SanitizeHealthField(fields[6], healthMaxShellRunes)
		isRoot := rawName == "root"
		if !isRoot && !isInteractiveShell(shell) {
			continue
		}
		name := shared.SanitizeHealthField(rawName, healthMaxNameRunes)
		if name == "" {
			continue
		}
		out = append(out, passwdAuditAccount{
			RawName: rawName,
			Name:    name,
			UID:     uid,
			Home:    home,
			Shell:   shell,
			IsRoot:  isRoot,
		})
	}
	return out
}

func collectSSHKeyFacts(env healthEnv, facts *shared.HealthFacts, sshdGlobalOut, sshdRootOut, passwdRaw string, passwdOK bool, recordErr func(string, error)) {
	if facts.SSH == nil {
		facts.SSH = &shared.HealthSSHFacts{}
	}
	kf := &shared.HealthSSHKeysFacts{}
	facts.SSH.Keys = kf

	patterns, foundPatterns := parseSSHDAuthorizedKeysFile(sshdGlobalOut)
	if !foundPatterns {
		patterns = append([]string(nil), defaultAuthorizedKeysFiles...)
		kf.UsedDefaultPaths = true
	}
	rootPatterns, foundRootPatterns := parseSSHDAuthorizedKeysFile(sshdRootOut)
	if !foundRootPatterns {
		rootPatterns = patterns
		if strings.TrimSpace(sshdRootOut) == "" || facts.Errors["ssh_root"] != "" {
			kf.RootPathsFallback = true
		}
	}
	reportedPatterns := append([]string(nil), patterns...)
	for _, rp := range rootPatterns {
		if !slices.Contains(reportedPatterns, rp) {
			reportedPatterns = append(reportedPatterns, rp)
		}
	}
	kf.AuthorizedKeysFiles = reportedPatterns
	kf.HasAuthorizedKeysCommand = parseSSHDAuthorizedKeysCommand(sshdGlobalOut) || parseSSHDAuthorizedKeysCommand(sshdRootOut)

	if !passwdOK {
		recordErr("ssh_keys", errMissingPasswdForSSHKeys)
		return
	}

	recordIncomplete := func(issue shared.HealthSSHKeyFileIssue) {
		issue.User = shared.SanitizeHealthField(issue.User, healthMaxNameRunes)
		issue.Path = shared.SanitizeHealthField(issue.Path, healthMaxKeyPathRunes)
		if issue.Reason != shared.SSHKeyFileIssueOversized {
			issue.Size = 0
		}
		if issue.Reason == shared.SSHKeyFileIssueReadError {
			issue.Error = shared.SanitizeHealthField(issue.Error, 64)
		} else {
			issue.Error = ""
		}
		if len(kf.IncompleteFiles) >= healthMaxIncompleteKeyFiles {
			kf.IncompleteFilesTruncated = true
			return
		}
		kf.IncompleteFiles = append(kf.IncompleteFiles, issue)
	}

	accounts := parsePasswdAuditAccounts(passwdRaw)
	seenKey := map[string]bool{}
	for _, acct := range accounts {
		acctPatterns := patterns
		if acct.IsRoot {
			acctPatterns = rootPatterns
		}
		seenPath := map[string]bool{}
		for _, pattern := range acctPatterns {
			fullPath := expandAuthorizedKeysPath(pattern, acct.RawName, acct.UID, acct.Home)
			if fullPath == "" || seenPath[fullPath] {
				continue
			}
			seenPath[fullPath] = true

			readRes := env.ReadAuthorizedKeyFile(fullPath, healthMaxAuthorizedKeyFileBytes)
			if readRes.Missing {
				continue
			}
			if readRes.NotRegular {
				recordIncomplete(shared.HealthSSHKeyFileIssue{
					User:   acct.Name,
					Path:   fullPath,
					Reason: shared.SSHKeyFileIssueNotRegular,
				})
				continue
			}
			if readRes.ErrorKind != "" {
				recordIncomplete(shared.HealthSSHKeyFileIssue{
					User:   acct.Name,
					Path:   fullPath,
					Reason: shared.SSHKeyFileIssueReadError,
					Error:  readRes.ErrorKind,
				})
				continue
			}
			if readRes.Oversized {
				recordIncomplete(shared.HealthSSHKeyFileIssue{
					User:   acct.Name,
					Path:   fullPath,
					Reason: shared.SSHKeyFileIssueOversized,
					Size:   readRes.Size,
				})
			}

			// Always parse the first 64 KiB (even when oversized) and continue
			// traversing all remaining files past 500 keys so TotalKeys and any
			// later incomplete files are accurately accounted for.
			parsed := parseAuthorizedKeysContent(acct.Name, readRes.Data)
			for _, k := range parsed {
				dedup := k.User + "\x00" + k.Fingerprint
				if seenKey[dedup] {
					continue
				}
				seenKey[dedup] = true
				kf.TotalKeys++
				if len(kf.Keys) < healthMaxAuthorizedKeys {
					kf.Keys = append(kf.Keys, k)
				} else {
					kf.Truncated = true
				}
			}
		}
	}
	kf.Checked = true
}

var errMissingPasswdForSSHKeys = errStatic("缺少 /etc/passwd 数据，无法审计授权公钥")

type errStatic string

func (e errStatic) Error() string { return string(e) }

// parseAuthorizedKeysContent parses authorized_keys bytes line-by-line.
// Invalid lines (including non-key files such as /etc/shadow) are silently
// discarded so raw file contents can never appear in the returned slice.
func parseAuthorizedKeysContent(user string, data []byte) []shared.HealthAuthorizedKey {
	var out []shared.HealthAuthorizedKey
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || pub == nil {
			continue
		}
		keyType := shared.SanitizeHealthField(pub.Type(), 64)
		fp := ssh.FingerprintSHA256(pub)
		if keyType == "" || fp == "" {
			continue
		}
		rsaBits := 0
		if keyType == ssh.KeyAlgoRSA {
			if cpk, ok := pub.(ssh.CryptoPublicKey); ok {
				if rsaPub, ok := cpk.CryptoPublicKey().(*rsa.PublicKey); ok && rsaPub != nil && rsaPub.N != nil {
					rsaBits = rsaPub.N.BitLen()
				}
			}
		}
		out = append(out, shared.HealthAuthorizedKey{
			User:        user,
			Type:        keyType,
			Fingerprint: fp,
			RSABits:     rsaBits,
			Comment:     shared.SanitizeHealthField(comment, healthMaxKeyCommentRunes),
			Options:     extractAllowlistedSSHKeyOptions(opts),
		})
	}
	return out
}

func extractAllowlistedSSHKeyOptions(rawOpts []string) []string {
	if len(rawOpts) == 0 {
		return nil
	}
	var out []string
	for _, opt := range rawOpts {
		name := opt
		if eq := strings.IndexByte(opt, '='); eq >= 0 {
			name = opt[:eq]
		}
		name = strings.ToLower(strings.TrimSpace(name))
		canonical, ok := knownSSHKeyOptionNames[name]
		if !ok {
			continue
		}
		if !slices.Contains(out, canonical) {
			out = append(out, canonical)
		}
	}
	return out
}
