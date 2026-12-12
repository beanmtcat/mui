package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	defaultTrivyCacheDir  = "/trivy-cache"
	defaultImageScanTmp   = "/app/scan-tmp"
	trivyTokenHeaderName  = "X-Mui-Trivy-Token"
	maxImageVulnFindings  = 200
	maxImageVulnTitleLen  = 200
	maxImageScanOutBytes  = 64 << 20 // 64 MiB
	minImageScanFreeBytes = 2 << 30  // 2 GiB
	imageScanDBStaleAge   = 3 * 24 * time.Hour

	imageUnsupportedLocalBuild         = "local_build"
	imageUnsupportedUnknownSource      = "unknown_source"
	imageUnsupportedRetagged           = "retagged"
	imageUnsupportedNoRepoDigest       = "no_repo_digest"
	imageUnsupportedRegistryNotAllowed = "registry_not_allowed"
	imageUnsupportedPlatform           = "platform"
	imageUnsupportedInvalidRef         = "invalid_ref"
)

func imageUnsupportedKindLabel(kind string) string {
	switch kind {
	case imageUnsupportedLocalBuild:
		return "本地构建"
	case imageUnsupportedUnknownSource:
		return "来源未知"
	case imageUnsupportedRetagged:
		return "重打标签"
	case imageUnsupportedNoRepoDigest:
		return "未推送"
	case imageUnsupportedRegistryNotAllowed:
		return "仓库不在范围"
	case imageUnsupportedPlatform:
		return "平台信息缺失"
	case imageUnsupportedInvalidRef:
		return "引用无效"
	default:
		return "其他"
	}
}

func classifyRepoParseReasonKind(err error) string {
	if err != nil && strings.Contains(err.Error(), "不在可扫描范围内") {
		return imageUnsupportedRegistryNotAllowed
	}
	return imageUnsupportedInvalidRef
}

// allowedImageRegistryHosts is the strict SSRF allowlist of public OCI
// registries the panel is allowed to contact when scanning container images.
var allowedImageRegistryHosts = map[string]bool{
	"docker.io":         true,
	"ghcr.io":           true,
	"quay.io":           true,
	"gcr.io":            true,
	"registry.k8s.io":   true,
	"public.ecr.aws":    true,
	"mcr.microsoft.com": true,
	"lscr.io":           true,
}

var (
	imageDigestRe          = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRepoSegmentRe     = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	imagePlatformOSRe      = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	imagePlatformArchRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	imagePlatformVariantRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	imageTagRe             = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	trivyVersionLineRe     = regexp.MustCompile(`(?i)Version:\s*([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)`)
)

// parsedImageRef is a strictly validated, normalized digest-pinned OCI image
// reference safe to pass as the final positional argument to `trivy image`.
type parsedImageRef struct {
	Host      string // canonical allowlisted registry host, e.g. "docker.io", "ghcr.io"
	RepoPath  string // canonical lowercase repository path, e.g. "library/nginx", "org/app"
	Digest    string // "sha256:<64 lowercase hex>"
	Canonical string // "<Host>/<RepoPath>@<Digest>"
}

// resolvedContainerImageTarget holds the scan eligibility outcome for one
// running Docker container reported by an Agent.
type resolvedContainerImageTarget struct {
	ContainerName string
	Image         string
	Exposed       bool
	Exposure      containerExposureInfo
	Supported     bool
	Reason        string // populated when !Supported
	ReasonKind    string // enum kind populated when !Supported
	RegistryHost  string // canonical host when Supported
	ImageRef      string // normalized "<host>/<repo>@sha256:..." when Supported
	Digest        string // "sha256:..." (or synthetic unsupported key when recording unsupported rows)
	Platform      string // normalized "os/arch[/variant]"
}

func isNumericIPv4Host(host string) bool {
	if host == "" {
		return false
	}
	// Reject decimal / octal / hex integer IP representations such as 2130706433 or 0x7f000001.
	if strings.HasPrefix(host, "0x") || strings.HasPrefix(host, "0X") {
		if len(host) > 2 {
			allHex := true
			for _, r := range host[2:] {
				if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
					allHex = false
					break
				}
			}
			if allHex {
				return true
			}
		}
	}
	allDigitsOrDots := true
	for _, r := range host {
		if !((r >= '0' && r <= '9') || r == '.') {
			allDigitsOrDots = false
			break
		}
	}
	return allDigitsOrDots
}

// canonicalizeAndAllowRegistryHost validates an explicit registry host against
// the SSRF rules and public registry allowlist.
func canonicalizeAndAllowRegistryHost(rawHost string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	safe := shared.SanitizeHealthField(host, 64)
	if host == "" {
		return "", errors.New("镜像引用格式无效")
	}
	if strings.Contains(host, ":") || strings.ContainsAny(host, "[]/\\ \t\r\n") {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	if net.ParseIP(host) != nil || isNumericIPv4Host(host) {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	if !strings.Contains(host, ".") {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	switch host {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		host = "docker.io"
	}
	if !allowedImageRegistryHosts[host] {
		return "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", safe)
	}
	return host, nil
}

// parseNormalizedRepo splits a repository string (without tag or digest) into
// its canonical registry host and lowercase repository path, enforcing the
// strict SSRF allowlist.
func parseNormalizedRepo(repoRaw string) (host, repoPath string, err error) {
	if repoRaw == "" || len(repoRaw) > 255 {
		return "", "", errors.New("镜像引用格式无效")
	}
	if strings.HasPrefix(repoRaw, "-") {
		return "", "", errors.New("镜像引用格式无效")
	}
	if strings.Contains(repoRaw, "://") || strings.ContainsAny(repoRaw, " \t\r\n?#\\@") {
		return "", "", errors.New("镜像引用格式无效")
	}
	parts := strings.Split(repoRaw, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", errors.New("镜像引用格式无效")
		}
	}

	if len(parts) == 1 {
		seg := strings.ToLower(parts[0])
		if seg == "localhost" || strings.ContainsAny(seg, ".:[]") || net.ParseIP(seg) != nil || isNumericIPv4Host(seg) {
			return "", "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", shared.SanitizeHealthField(seg, 64))
		}
		if !imageRepoSegmentRe.MatchString(seg) {
			return "", "", errors.New("镜像引用格式无效")
		}
		return "docker.io", "library/" + seg, nil
	}

	first := strings.ToLower(parts[0])
	if strings.Contains(first, ":") {
		// Reject host:port (e.g. registry:5000/app, 127.0.0.1:5000/app, docker.io:443/library/nginx).
		return "", "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", shared.SanitizeHealthField(first, 64))
	}
	// Check whether any remaining segment contains ":" (tag mixed into repo path).
	for _, seg := range parts[1:] {
		if strings.Contains(seg, ":") {
			return "", "", errors.New("镜像引用格式无效")
		}
	}

	explicitHost := first == "localhost" || strings.ContainsAny(first, ".[]") || net.ParseIP(first) != nil || isNumericIPv4Host(first)
	var rest []string
	if explicitHost {
		host, err = canonicalizeAndAllowRegistryHost(first)
		if err != nil {
			return "", "", err
		}
		rest = parts[1:]
		if host == "docker.io" && len(rest) == 1 {
			rest = []string{"library", rest[0]}
		}
		if host == "docker.io" && len(rest) > 2 {
			return "", "", errors.New("镜像引用格式无效")
		}
	} else {
		// No dot or port in first segment: Docker Hub only supports 2-segment
		// "<namespace>/<repo>" shorthand (e.g. library/nginx). Three or more
		// segments with a single-label prefix indicate a single-label internal
		// registry host (e.g. registry/team/app) and must be rejected.
		if len(parts) > 2 {
			return "", "", fmt.Errorf("镜像仓库不在可扫描范围内（%s）", shared.SanitizeHealthField(first, 64))
		}
		host = "docker.io"
		rest = parts
	}

	normRest := make([]string, 0, len(rest))
	for _, seg := range rest {
		low := strings.ToLower(seg)
		if !imageRepoSegmentRe.MatchString(low) {
			return "", "", errors.New("镜像引用格式无效")
		}
		normRest = append(normRest, low)
	}
	return host, strings.Join(normRest, "/"), nil
}

// parseAndValidateDigestReference parses, normalizes, and strictly validates a
// digest-pinned image reference ("<repo>@sha256:<64hex>"). Tag+digest mixed
// forms, leading dashes, non-sha256 digests, IPs, localhost, single-label
// hosts, hosts with ports, and non-allowlisted registries are all rejected.
func parseAndValidateDigestReference(raw string) (parsedImageRef, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}
	if strings.HasPrefix(raw, "-") {
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}
	if strings.ContainsAny(raw, " \t\r\n?#\\") || strings.Contains(raw, "://") {
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}
	repoRaw, digestRaw, ok := strings.Cut(raw, "@")
	if !ok || repoRaw == "" || digestRaw == "" || strings.Contains(digestRaw, "@") {
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}
	if !imageDigestRe.MatchString(digestRaw) {
		return parsedImageRef{}, errors.New("镜像摘要格式无效")
	}
	// Reject tag+digest mixed syntax (e.g. nginx:1.26@sha256:...) as well as host:port.
	if strings.Contains(repoRaw, ":") {
		first, _, hasSlash := strings.Cut(repoRaw, "/")
		if hasSlash && strings.Contains(first, ":") {
			return parsedImageRef{}, fmt.Errorf("镜像仓库不在可扫描范围内（%s）", shared.SanitizeHealthField(strings.ToLower(first), 64))
		}
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}

	host, repoPath, err := parseNormalizedRepo(repoRaw)
	if err != nil {
		return parsedImageRef{}, err
	}
	canonical := host + "/" + repoPath + "@" + digestRaw
	if strings.HasPrefix(canonical, "-") {
		return parsedImageRef{}, errors.New("镜像引用格式无效")
	}
	return parsedImageRef{
		Host:      host,
		RepoPath:  repoPath,
		Digest:    digestRaw,
		Canonical: canonical,
	}, nil
}

// extractContainerImageRepo extracts the canonical repository key (host + "/" + path)
// from a container's configured Image string (which may include a tag or digest)
// for matching against RepoDigests. It does not require the host to be in the
// allowlist; it also returns any raw host name when unallowlisted so error
// messages stay informative.
func extractContainerImageRepo(image string) (repoKey string, rawHost string, isBareImageID bool, err error) {
	img := strings.TrimSpace(image)
	if img == "" {
		return "", "", false, errors.New("镜像名称为空")
	}
	if strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n?#\\") || strings.Contains(img, "://") {
		return "", "", false, errors.New("镜像引用格式无效")
	}
	if imageDigestRe.MatchString(img) {
		return "", "", true, nil
	}
	repoPart := img
	if idx := strings.IndexByte(repoPart, '@'); idx >= 0 {
		repoPart = repoPart[:idx]
	}
	// Strip optional trailing :tag after the last "/".
	lastSlash := strings.LastIndexByte(repoPart, '/')
	if colon := strings.LastIndexByte(repoPart, ':'); colon > lastSlash {
		tag := repoPart[colon+1:]
		if !imageTagRe.MatchString(tag) {
			return "", "", false, errors.New("镜像引用格式无效")
		}
		repoPart = repoPart[:colon]
	}
	if repoPart == "" {
		return "", "", false, errors.New("镜像引用格式无效")
	}
	parts := strings.Split(repoPart, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", false, errors.New("镜像引用格式无效")
		}
	}
	if len(parts) == 1 {
		seg := strings.ToLower(parts[0])
		if seg == "localhost" || strings.ContainsAny(seg, ".:[]") || net.ParseIP(seg) != nil || isNumericIPv4Host(seg) {
			return seg, seg, false, nil
		}
		return "docker.io/library/" + seg, "docker.io", false, nil
	}
	first := strings.ToLower(parts[0])
	if first == "localhost" || strings.ContainsAny(first, ".:[]") || net.ParseIP(first) != nil || isNumericIPv4Host(first) {
		canonHost := first
		switch canonHost {
		case "docker.io", "index.docker.io", "registry-1.docker.io":
			canonHost = "docker.io"
		}
		rest := parts[1:]
		if canonHost == "docker.io" && len(rest) == 1 {
			rest = []string{"library", rest[0]}
		}
		lowRest := make([]string, len(rest))
		for i, s := range rest {
			lowRest[i] = strings.ToLower(s)
		}
		return canonHost + "/" + strings.Join(lowRest, "/"), first, false, nil
	}
	if len(parts) > 2 {
		lowRest := make([]string, len(parts)-1)
		for i, s := range parts[1:] {
			lowRest[i] = strings.ToLower(s)
		}
		return first + "/" + strings.Join(lowRest, "/"), first, false, nil
	}
	return "docker.io/" + strings.ToLower(parts[0]) + "/" + strings.ToLower(parts[1]), "docker.io", false, nil
}

// normalizeContainerPlatform builds and validates "<os>/<arch>[/<variant>]" from
// Agent-reported Docker image metadata. Empty ImageOS defaults to "linux".
func normalizeContainerPlatform(imageOS, imageArch, imageVariant string) (string, error) {
	osVal := strings.ToLower(strings.TrimSpace(imageOS))
	if osVal == "" {
		osVal = "linux"
	}
	archVal := strings.ToLower(strings.TrimSpace(imageArch))
	variantVal := strings.ToLower(strings.TrimSpace(imageVariant))
	if archVal == "" {
		return "", errors.New("容器平台信息缺失")
	}
	if !imagePlatformOSRe.MatchString(osVal) || !imagePlatformArchRe.MatchString(archVal) {
		return "", errors.New("容器平台信息无效")
	}
	if variantVal != "" {
		if !imagePlatformVariantRe.MatchString(variantVal) {
			return "", errors.New("容器平台信息无效")
		}
		return osVal + "/" + archVal + "/" + variantVal, nil
	}
	return osVal + "/" + archVal, nil
}

// resolveContainerImageTarget turns one Agent-reported Docker container into a
// strictly validated scan target (or an unsupported target with a clear reason).
func resolveContainerImageTarget(c shared.HealthDockerContainer, facts shared.HealthFacts, server shared.Server) resolvedContainerImageTarget {
	name := strings.TrimSpace(c.Name)
	if name == "" {
		name = strings.TrimSpace(c.ID)
	}
	exp := evaluateContainerExposure(c, facts, server)
	out := resolvedContainerImageTarget{
		ContainerName: shared.SanitizeHealthField(name, 128),
		Image:         shared.SanitizeHealthField(c.Image, 256),
		Exposed:       exp.Exposed,
		Exposure:      exp,
	}

	platform, platErr := normalizeContainerPlatform(c.ImageOS, c.ImageArch, c.ImageVariant)
	if platErr == nil {
		out.Platform = platform
	}

	if len(c.RepoDigests) == 0 {
		out.Reason = "本地构建或未推送镜像，无 RepoDigests"
		out.ReasonKind = imageUnsupportedNoRepoDigest
		return out
	}

	imgRepoKey, _, isBareID, imgErr := extractContainerImageRepo(c.Image)
	if imgErr != nil {
		out.Reason = imgErr.Error()
		out.ReasonKind = imageUnsupportedInvalidRef
		return out
	}

	// Find matching RepoDigests entry whose repository matches container Image.
	matchedRaw := ""
	var firstMatchErr error
	for _, rd := range c.RepoDigests {
		rd = strings.TrimSpace(rd)
		if rd == "" {
			continue
		}
		if isBareID {
			if len(c.RepoDigests) == 1 {
				matchedRaw = rd
				break
			}
			continue
		}
		rdRepoPart, _, hasAt := strings.Cut(rd, "@")
		if !hasAt || rdRepoPart == "" {
			continue
		}
		// Compute comparable repo key even if host is outside allowlist so we
		// produce an accurate "镜像仓库不在可扫描范围内" reason when matched.
		rdKey, _, _, err := extractContainerImageRepo(rdRepoPart)
		if err != nil {
			continue
		}
		if rdKey == imgRepoKey {
			matchedRaw = rd
			break
		}
	}

	if matchedRaw == "" {
		// If none matched by repo name, check if the image itself points at a disallowed host.
		if !isBareID {
			if _, _, err := parseNormalizedRepo(imgRepoKey); err != nil {
				out.Reason = err.Error()
				out.ReasonKind = classifyRepoParseReasonKind(err)
				return out
			}
		}
		out.Reason = "无匹配的 RepoDigests（本地重打标签或未推送镜像）"
		out.ReasonKind = imageUnsupportedRetagged
		return out
	}

	if c.ImageStore == "containerd" {
		matchedRepoPart, matchedDigest, hasAt := strings.Cut(matchedRaw, "@")
		if hasAt && imageDigestRe.MatchString(matchedDigest) {
			out.Digest = matchedDigest
		}
		if len(c.ImagePullRepos) > 0 {
			pullKeys := make(map[string]bool, len(c.ImagePullRepos))
			for _, rawRepo := range c.ImagePullRepos {
				if rk, _, isID, err := extractContainerImageRepo(rawRepo); err == nil && !isID && rk != "" {
					pullKeys[rk] = true
				}
			}
			matchedRepoKey := ""
			if matchedRepoPart != "" {
				if rk, _, isID, err := extractContainerImageRepo(matchedRepoPart); err == nil && !isID {
					matchedRepoKey = rk
				}
			}
			if matchedRepoKey == "" || !pullKeys[matchedRepoKey] {
				out.Reason = "镜像来源仓库与 RepoDigests 不一致（可能为本地重打标签）"
				out.ReasonKind = imageUnsupportedRetagged
				return out
			}
		} else if c.ImageSource == "build" {
			out.Reason = "本地构建镜像，未从镜像仓库拉取，不支持远程扫描"
			out.ReasonKind = imageUnsupportedLocalBuild
			return out
		} else {
			out.Reason = "无法确认镜像来源（可能为 docker load 导入或本地构建），重新从仓库拉取后可扫描"
			out.ReasonKind = imageUnsupportedUnknownSource
			return out
		}
	}

	parsed, err := parseAndValidateDigestReference(matchedRaw)
	if err != nil {
		firstMatchErr = err
		// Preserve valid digest if available so unsupported records can key cleanly.
		if _, d, ok := strings.Cut(matchedRaw, "@"); ok && imageDigestRe.MatchString(d) {
			out.Digest = d
		}
		out.Reason = firstMatchErr.Error()
		out.ReasonKind = classifyRepoParseReasonKind(firstMatchErr)
		return out
	}
	out.Digest = parsed.Digest
	out.ImageRef = parsed.Canonical
	out.RegistryHost = parsed.Host

	if platErr != nil {
		out.Reason = platErr.Error()
		out.ReasonKind = imageUnsupportedPlatform
		return out
	}
	out.Supported = true
	return out
}

// unsupportedScanStorageKey computes a collision-free (digest, platform) primary
// key for persisting unsupported container entries in mui_image_scans.
func unsupportedScanStorageKey(t resolvedContainerImageTarget) (digestKey, platformKey string) {
	platformKey = t.Platform
	if platformKey == "" {
		platformKey = "unknown"
	}
	if imageDigestRe.MatchString(t.Digest) {
		return t.Digest, platformKey
	}
	sum := sha256.Sum256([]byte(t.Image + "\x00" + platformKey))
	return "unsupported:" + hex.EncodeToString(sum[:16]), platformKey
}

type trivyJSONReport struct {
	SchemaVersion int               `json:"SchemaVersion"`
	Results       []trivyJSONResult `json:"Results"`
}

type trivyJSONResult struct {
	Target          string                `json:"Target"`
	Class           string                `json:"Class"`
	Type            string                `json:"Type"`
	Vulnerabilities []trivyJSONVulnEntry  `json:"Vulnerabilities"`
}

type trivyJSONVulnEntry struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Status           string `json:"Status"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
}

// parseTrivyScanJSON parses Trivy JSON output into a compact, sanitized summary:
//   - Deduplicates entries by (VulnerabilityID, PkgName, InstalledVersion)
//   - Classifies FixedVersion != "" or Status == "fixed" as fixable
//   - Keeps at most 200 fixable CRITICAL/HIGH findings (setting Truncated=true on overflow)
//   - Sanitizes all strings and truncates titles to 200 runes
//   - Marks JavaDBSkipped=true since JAR analysis / Java DB is skipped in Phase E
func parseTrivyScanJSON(data []byte) (shared.HealthImageScanResult, error) {
	var rep trivyJSONReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return shared.HealthImageScanResult{}, fmt.Errorf("解析 Trivy 扫描结果失败: %w", err)
	}

	type dedupKey struct {
		id  string
		pkg string
		ver string
	}
	type vulnRecord struct {
		id        string
		pkg       string
		installed string
		fixed     string
		severity  string // critical | high | medium | low | unknown
		fixable   bool
		title     string
	}

	seen := make(map[dedupKey]int)
	records := make([]vulnRecord, 0, 64)

	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			id := shared.SanitizeHealthField(v.VulnerabilityID, 64)
			pkg := shared.SanitizeHealthField(v.PkgName, 128)
			installed := shared.SanitizeHealthField(v.InstalledVersion, 96)
			if id == "" || pkg == "" {
				continue
			}
			fixed := shared.SanitizeHealthField(v.FixedVersion, 96)
			status := strings.ToLower(strings.TrimSpace(v.Status))
			fixable := fixed != "" || status == "fixed"
			sev := normalizeTrivySeverity(v.Severity)
			title := shared.SanitizeHealthField(v.Title, maxImageVulnTitleLen)

			key := dedupKey{id: id, pkg: pkg, ver: installed}
			if idx, exists := seen[key]; exists {
				// Merge richer info if the duplicate carries a fixed version,
				// higher severity, or non-empty title without double-counting.
				cur := &records[idx]
				if fixable && !cur.fixable {
					cur.fixable = true
				}
				if cur.fixed == "" && fixed != "" {
					cur.fixed = fixed
				}
				if trivySeverityRank(sev) > trivySeverityRank(cur.severity) {
					cur.severity = sev
				}
				if cur.title == "" && title != "" {
					cur.title = title
				}
				continue
			}
			seen[key] = len(records)
			records = append(records, vulnRecord{
				id:        id,
				pkg:       pkg,
				installed: installed,
				fixed:     fixed,
				severity:  sev,
				fixable:   fixable,
				title:     title,
			})
		}
	}

	out := shared.HealthImageScanResult{
		JavaDBSkipped: true,
	}
	findings := make([]shared.HealthImageVulnItem, 0)
	for _, rec := range records {
		out.Total++
		switch rec.severity {
		case shared.HealthSeverityCritical:
			if rec.fixable {
				out.CriticalFixable++
				findings = append(findings, shared.HealthImageVulnItem{
					ID:               rec.id,
					PkgName:          rec.pkg,
					InstalledVersion: rec.installed,
					FixedVersion:     rec.fixed,
					Severity:         shared.HealthSeverityCritical,
					Title:            rec.title,
				})
			} else {
				out.CriticalUnfixed++
			}
		case shared.HealthSeverityHigh:
			if rec.fixable {
				out.HighFixable++
				findings = append(findings, shared.HealthImageVulnItem{
					ID:               rec.id,
					PkgName:          rec.pkg,
					InstalledVersion: rec.installed,
					FixedVersion:     rec.fixed,
					Severity:         shared.HealthSeverityHigh,
					Title:            rec.title,
				})
			} else {
				out.HighUnfixed++
			}
		case shared.HealthSeverityMedium:
			out.Medium++
		case shared.HealthSeverityLow:
			out.Low++
		default:
			out.Unknown++
		}
	}

	slices.SortFunc(findings, func(a, b shared.HealthImageVulnItem) int {
		if ra, rb := trivySeverityRank(a.Severity), trivySeverityRank(b.Severity); ra != rb {
			return rb - ra
		}
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		if a.PkgName != b.PkgName {
			return strings.Compare(a.PkgName, b.PkgName)
		}
		return strings.Compare(a.InstalledVersion, b.InstalledVersion)
	})
	if len(findings) > maxImageVulnFindings {
		findings = findings[:maxImageVulnFindings]
		out.Truncated = true
	}
	out.Findings = findings
	return out, nil
}

func normalizeTrivySeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return shared.HealthSeverityCritical
	case "HIGH":
		return shared.HealthSeverityHigh
	case "MEDIUM":
		return shared.HealthSeverityMedium
	case "LOW":
		return shared.HealthSeverityLow
	default:
		return "unknown"
	}
}

func trivySeverityRank(sev string) int {
	switch sev {
	case shared.HealthSeverityCritical:
		return 4
	case shared.HealthSeverityHigh:
		return 3
	case shared.HealthSeverityMedium:
		return 2
	case shared.HealthSeverityLow:
		return 1
	default:
		return 0
	}
}

type trivyDBMetadataFile struct {
	Version      int       `json:"Version"`
	NextUpdate   time.Time `json:"NextUpdate"`
	UpdatedAt    time.Time `json:"UpdatedAt"`
	DownloadedAt time.Time `json:"DownloadedAt"`
}

// readTrivyDBUpdatedAt reads UpdatedAt (falling back to DownloadedAt) from the
// read-only mounted Trivy cache directory (<cacheDir>/db/metadata.json).
// Missing or unreadable metadata returns a zero time without erroring out scans.
func readTrivyDBUpdatedAt(cacheDir string) time.Time {
	if strings.TrimSpace(cacheDir) == "" {
		return time.Time{}
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "db", "metadata.json"))
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		return time.Time{}
	}
	var meta trivyDBMetadataFile
	if err := json.Unmarshal(raw, &meta); err != nil {
		return time.Time{}
	}
	if !meta.UpdatedAt.IsZero() {
		return meta.UpdatedAt.UTC()
	}
	if !meta.DownloadedAt.IsZero() {
		return meta.DownloadedAt.UTC()
	}
	return time.Time{}
}

func parseTrivyVersionOutput(out string) string {
	if m := trivyVersionLineRe.FindStringSubmatch(out); len(m) == 2 {
		return shared.SanitizeHealthField(m[1], 32)
	}
	return ""
}
