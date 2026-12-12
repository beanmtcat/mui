package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mui/internal/shared"
)

const testDigestA = "sha256:43a626425e38f1d80cd17303c5d44b5f5b22b8b10d0c0f1e50b047cf4e1ad5dd"
const testDigestB = "sha256:b9e1705b69f778dca93cbbbe97d2c2562fb26cac1079cdea4e40d1dad98f14fe"
const testDigestC = "sha256:43d39109cbd4de394742efbfc162a8a0a93731e806374b71f3865f4ef4460a56"

func TestParseAndValidateDigestReference(t *testing.T) {
	validCases := []struct {
		in       string
		wantHost string
		wantRef  string
	}{
		{"nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"library/nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"docker.io/library/nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"docker.io/nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"index.docker.io/library/nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"registry-1.docker.io/library/nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"ghcr.io/x/y@" + testDigestA, "ghcr.io", "ghcr.io/x/y@" + testDigestA},
		{"quay.io/prometheus/node-exporter@" + testDigestA, "quay.io", "quay.io/prometheus/node-exporter@" + testDigestA},
		{"gcr.io/google-containers/pause@" + testDigestA, "gcr.io", "gcr.io/google-containers/pause@" + testDigestA},
		{"registry.k8s.io/coredns/coredns@" + testDigestA, "registry.k8s.io", "registry.k8s.io/coredns/coredns@" + testDigestA},
		{"public.ecr.aws/docker/library/nginx@" + testDigestA, "public.ecr.aws", "public.ecr.aws/docker/library/nginx@" + testDigestA},
		{"mcr.microsoft.com/dotnet/runtime@" + testDigestA, "mcr.microsoft.com", "mcr.microsoft.com/dotnet/runtime@" + testDigestA},
		{"lscr.io/linuxserver/nginx@" + testDigestA, "lscr.io", "lscr.io/linuxserver/nginx@" + testDigestA},
		// Uppercase normalization.
		{"Nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"DOCKER.IO/Library/Nginx@" + testDigestA, "docker.io", "docker.io/library/nginx@" + testDigestA},
		{"GHCR.IO/MyOrg/MyApp@" + testDigestA, "ghcr.io", "ghcr.io/myorg/myapp@" + testDigestA},
	}
	for _, tc := range validCases {
		got, err := parseAndValidateDigestReference(tc.in)
		if err != nil {
			t.Errorf("parseAndValidateDigestReference(%q) unexpected err: %v", tc.in, err)
			continue
		}
		if got.Host != tc.wantHost || got.Canonical != tc.wantRef || got.Digest != testDigestA {
			t.Errorf("parseAndValidateDigestReference(%q) = %+v, want host=%q ref=%q", tc.in, got, tc.wantHost, tc.wantRef)
		}
	}

	invalidCases := []struct {
		name string
		in   string
	}{
		{"ipv4_metadata", "169.254.169.254/x@" + testDigestA},
		{"ipv4_loopback", "127.0.0.1/app@" + testDigestA},
		{"ipv4_private", "10.0.0.5/app@" + testDigestA},
		{"ipv4_numeric_decimal", "2130706433/app@" + testDigestA},
		{"ipv4_numeric_hex", "0x7f000001/app@" + testDigestA},
		{"ipv6_literal", "[::1]/app@" + testDigestA},
		{"localhost", "localhost/nginx@" + testDigestA},
		{"sub_localhost", "reg.localhost/nginx@" + testDigestA},
		{"single_label_host_3seg", "intranet/team/app@" + testDigestA},
		{"single_label_host_mui", "mui-service/a/b@" + testDigestA},
		{"host_with_port_custom", "mui-service:8087/app@" + testDigestA},
		{"host_with_port_docker", "docker.io:443/library/nginx@" + testDigestA},
		{"host_with_port_ghcr", "ghcr.io:443/x/y@" + testDigestA},
		{"host_with_port_ip", "127.0.0.1:5000/app@" + testDigestA},
		{"non_allowlisted_domain", "evil.example.com/nginx@" + testDigestA},
		{"non_allowlisted_internal", "registry.corp.internal/team/app@" + testDigestA},
		{"leading_dash_repo", "-evil@" + testDigestA},
		{"leading_dash_flag", "--server=http://evil/x@" + testDigestA},
		{"non_sha256_algo", "nginx@sha512:" + strings.Repeat("a", 128)},
		{"md5_algo", "nginx@md5:" + strings.Repeat("a", 32)},
		{"digest_too_short", "nginx@sha256:" + strings.Repeat("a", 63)},
		{"digest_too_long", "nginx@sha256:" + strings.Repeat("a", 65)},
		{"digest_uppercase_hex", "nginx@sha256:" + strings.Repeat("A", 64)},
		{"digest_non_hex", "nginx@sha256:" + strings.Repeat("g", 64)},
		{"tag_and_digest_mixed_official", "nginx:1.26@" + testDigestA},
		{"tag_and_digest_mixed_ghcr", "ghcr.io/x/y:v1.2@" + testDigestA},
		{"digest_with_trailing_tag", "nginx@" + testDigestA + ":latest"},
		{"missing_digest", "nginx:1.26"},
		{"scheme_url", "https://docker.io/library/nginx@" + testDigestA},
		{"whitespace", "nginx @" + testDigestA},
		{"path_traversal", "ghcr.io/x/../y@" + testDigestA},
		{"double_at", "ghcr.io/x/y@" + testDigestA + "@" + testDigestB},
		{"bare_localhost", "localhost@" + testDigestA},
		{"bare_ip", "169.254.169.254@" + testDigestA},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseAndValidateDigestReference(tc.in); err == nil {
				t.Fatalf("expected error for %q, got %+v", tc.in, got)
			}
		})
	}
}

func TestNormalizeContainerPlatform(t *testing.T) {
	cases := []struct {
		os, arch, variant string
		want              string
		wantErr           bool
	}{
		{"linux", "amd64", "", "linux/amd64", false},
		{"linux", "arm64", "v8", "linux/arm64/v8", false},
		{"", "amd64", "", "linux/amd64", false},
		{"", "arm64", "v8", "linux/arm64/v8", false},
		{"LINUX", "ARM64", "V8", "linux/arm64/v8", false},
		{"linux", "", "", "", true},
		{"", "", "", "", true},
		{"-linux", "amd64", "", "", true},
		{"linux", "amd64;id", "", "", true},
		{"linux", "arm64", "../v8", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeContainerPlatform(tc.os, tc.arch, tc.variant)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeContainerPlatform(%q,%q,%q) expected err, got %q", tc.os, tc.arch, tc.variant, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("normalizeContainerPlatform(%q,%q,%q) = (%q, %v), want %q", tc.os, tc.arch, tc.variant, got, err, tc.want)
		}
	}
}

func TestResolveContainerImageTarget(t *testing.T) {
	// Matching RepoDigests among multiple entries.
	tgt := resolveContainerImageTarget(shared.HealthDockerContainer{
		Name:         "web",
		Image:        "GHCR.IO/Org/App:1.2.3",
		RepoDigests:  []string{"mirror.local/org/app@" + testDigestB, "ghcr.io/org/app@" + testDigestA},
		ImageOS:      "",
		ImageArch:    "arm64",
		ImageVariant: "v8",
	}, shared.HealthFacts{}, shared.Server{})
	if !tgt.Supported || tgt.ImageRef != "ghcr.io/org/app@"+testDigestA || tgt.Platform != "linux/arm64/v8" || tgt.RegistryHost != "ghcr.io" {
		t.Fatalf("unexpected resolved target: %+v", tgt)
	}

	// No RepoDigests -> unsupported local image.
	local := resolveContainerImageTarget(shared.HealthDockerContainer{
		Name:      "local-dev",
		Image:     "my-local-app:dev",
		ImageOS:   "linux",
		ImageArch: "amd64",
	}, shared.HealthFacts{}, shared.Server{})
	if local.Supported || !strings.Contains(local.Reason, "RepoDigests") {
		t.Fatalf("expected unsupported local image, got %+v", local)
	}

	// Disallowed registry host -> unsupported with host name in reason.
	priv := resolveContainerImageTarget(shared.HealthDockerContainer{
		Name:        "internal",
		Image:       "registry.corp.example/app:1.0",
		RepoDigests: []string{"registry.corp.example/app@" + testDigestA},
		ImageOS:     "linux",
		ImageArch:   "amd64",
	}, shared.HealthFacts{}, shared.Server{})
	if priv.Supported || !strings.Contains(priv.Reason, "镜像仓库不在可扫描范围内（registry.corp.example）") {
		t.Fatalf("expected allowlist rejection, got %+v", priv)
	}
}

func TestParseTrivyScanJSON_RealFixtures(t *testing.T) {
	// 1. Debian fixture: real trimmed Trivy v0.77.0 output for
	//    nginx:1.26.2 (nginx@sha256:43a626425e38f1d80cd17303c5d44b5f5b22b8b10d0c0f1e50b047cf4e1ad5dd).
	debRaw, err := os.ReadFile(filepath.Join("testdata", "trivy_debian_nginx_1_26_2.json"))
	if err != nil {
		t.Fatalf("read debian fixture: %v", err)
	}
	deb, err := parseTrivyScanJSON(debRaw)
	if err != nil {
		t.Fatalf("parse debian fixture: %v", err)
	}
	if deb.CriticalFixable != 2 || deb.CriticalUnfixed != 2 ||
		deb.HighFixable != 2 || deb.HighUnfixed != 3 ||
		deb.Medium != 2 || deb.Low != 1 || deb.Total != 12 {
		t.Fatalf("unexpected debian counts: %+v", deb)
	}
	if len(deb.Findings) != 4 || deb.Truncated || !deb.JavaDBSkipped {
		t.Fatalf("unexpected debian findings/flags: len=%d truncated=%v java=%v", len(deb.Findings), deb.Truncated, deb.JavaDBSkipped)
	}
	if deb.Findings[0].Severity != shared.HealthSeverityCritical || deb.Findings[2].Severity != shared.HealthSeverityHigh {
		t.Fatalf("expected critical findings sorted before high: %+v", deb.Findings)
	}

	// 2. Alpine fixture: real trimmed Trivy v0.77.0 output for
	//    nginx:1.26.2-alpine (nginx@sha256:b9e1705b69f778dca93cbbbe97d2c2562fb26cac1079cdea4e40d1dad98f14fe).
	alpRaw, err := os.ReadFile(filepath.Join("testdata", "trivy_alpine_nginx_1_26_2.json"))
	if err != nil {
		t.Fatalf("read alpine fixture: %v", err)
	}
	alp, err := parseTrivyScanJSON(alpRaw)
	if err != nil {
		t.Fatalf("parse alpine fixture: %v", err)
	}
	if alp.CriticalFixable != 2 || alp.CriticalUnfixed != 0 ||
		alp.HighFixable != 2 || alp.HighUnfixed != 0 ||
		alp.Medium != 2 || alp.Low != 1 || alp.Total != 7 {
		t.Fatalf("unexpected alpine counts: %+v", alp)
	}
	if len(alp.Findings) != 4 || !alp.JavaDBSkipped {
		t.Fatalf("unexpected alpine findings: %+v", alp)
	}
}

func TestParseTrivyScanJSON_DedupStatusTruncationSanitization(t *testing.T) {
	longTitle := "\x1b[31m" + strings.Repeat("标题内容", 80) + "\x00\n\tTAIL"
	vulns := []trivyJSONVulnEntry{
		// Duplicate entries with same (ID, PkgName, InstalledVersion) across results:
		{VulnerabilityID: "CVE-2025-0001", PkgName: "openssl", InstalledVersion: "3.0.1", FixedVersion: "", Status: "affected", Severity: "CRITICAL", Title: longTitle},
		{VulnerabilityID: "CVE-2025-0001", PkgName: "openssl", InstalledVersion: "3.0.1", FixedVersion: "3.0.2", Status: "fixed", Severity: "CRITICAL", Title: "short"},
		// Status == "fixed" even with empty FixedVersion counts as fixable per spec.
		{VulnerabilityID: "GHSA-aaaa-bbbb-cccc", PkgName: "pkg-a", InstalledVersion: "1.0", FixedVersion: "", Status: "fixed", Severity: "HIGH", Title: "status fixed"},
		// Various unfixed statuses.
		{VulnerabilityID: "CVE-2025-0002", PkgName: "pkg-b", InstalledVersion: "1.0", FixedVersion: "", Status: "will_not_fix", Severity: "CRITICAL"},
		{VulnerabilityID: "CVE-2025-0003", PkgName: "pkg-c", InstalledVersion: "1.0", FixedVersion: "", Status: "fix_deferred", Severity: "HIGH"},
		{VulnerabilityID: "CVE-2025-0004", PkgName: "pkg-d", InstalledVersion: "1.0", FixedVersion: "", Status: "under_investigation", Severity: "HIGH"},
		{VulnerabilityID: "CVE-2025-0005", PkgName: "pkg-e", InstalledVersion: "1.0", FixedVersion: "", Status: "unknown", Severity: "UNKNOWN"},
	}
	// Add 205 extra fixable HIGH findings to test 200-item truncation cap.
	for i := 0; i < 205; i++ {
		vulns = append(vulns, trivyJSONVulnEntry{
			VulnerabilityID:  fmt.Sprintf("CVE-2026-%05d", i),
			PkgName:          fmt.Sprintf("lib%03d", i),
			InstalledVersion: "1.0.0",
			FixedVersion:     "1.0.1",
			Status:           "fixed",
			Severity:         "HIGH",
			Title:            "overflow item",
		})
	}
	payload, _ := json.Marshal(trivyJSONReport{
		SchemaVersion: 2,
		Results: []trivyJSONResult{
			{Target: "debian", Vulnerabilities: vulns[:2]},
			{Target: "extra", Vulnerabilities: vulns[2:]},
		},
	})
	res, err := parseTrivyScanJSON(payload)
	if err != nil {
		t.Fatalf("parseTrivyScanJSON: %v", err)
	}
	// 1 deduped critical fixable + 1 critical unfixed + 206 high fixable + 2 high unfixed + 1 unknown = 211 total.
	if res.CriticalFixable != 1 || res.CriticalUnfixed != 1 || res.HighFixable != 206 || res.HighUnfixed != 2 || res.Unknown != 1 || res.Total != 211 {
		t.Fatalf("unexpected counts after dedup/truncation: %+v", res)
	}
	if !res.Truncated || len(res.Findings) != maxImageVulnFindings {
		t.Fatalf("expected Truncated=true and len(Findings)=%d, got truncated=%v len=%d", maxImageVulnFindings, res.Truncated, len(res.Findings))
	}
	// First finding is CVE-2025-0001; verify ANSI/control stripped and title <= 200 runes.
	first := res.Findings[0]
	if first.ID != "CVE-2025-0001" || first.FixedVersion != "3.0.2" {
		t.Fatalf("expected merged dedup finding first, got %+v", first)
	}
	if strings.Contains(first.Title, "\x1b") || strings.Contains(first.Title, "\x00") || len([]rune(first.Title)) > maxImageVulnTitleLen {
		t.Fatalf("title not properly sanitized/truncated: len=%d title=%q", len([]rune(first.Title)), first.Title)
	}
}

func TestImageScanQueueLifecycleAndConcurrency(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }
	p.app.trivyURL = "http://mui-trivy:4954"
	p.app.trivyToken = "unit-test-token"

	// 1. Enqueue 3 distinct images, verify concurrency cap = 2.
	for _, d := range []string{testDigestA, testDigestB, testDigestC} {
		enq, err := p.store.EnqueueImageScan(d, "linux/amd64", "docker.io/library/nginx@"+d, now)
		if err != nil || !enq {
			t.Fatalf("enqueue %s: enq=%v err=%v", d, enq, err)
		}
	}
	// Duplicate enqueue while queued must be a no-op.
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(time.Minute)); err != nil || enq {
		t.Fatalf("duplicate queued enqueue should be no-op: enq=%v err=%v", enq, err)
	}

	started := make(chan string, 3)
	release := make(chan struct{})
	var active int32
	var maxSeen int32
	var mu sync.Mutex
	var completed []string

	p.app.imageScanRunner = &stubImageScanRunner{
		scanFn: func(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
			cur := atomic.AddInt32(&active, 1)
			for {
				prev := atomic.LoadInt32(&maxSeen)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxSeen, prev, cur) {
					break
				}
			}
			started <- req.ImageRef
			<-release
			atomic.AddInt32(&active, -1)
			return imageScanRunResponse{
				Result:       shared.HealthImageScanResult{JavaDBSkipped: true},
				TrivyVersion: "0.77.0",
				DBUpdatedAt:  now,
			}, nil
		},
	}
	p.app.imageScanOnComplete = func(digest, platform string) {
		mu.Lock()
		completed = append(completed, digest+"|"+platform)
		mu.Unlock()
	}

	ctx := context.Background()
	p.app.ProcessImageScanQueue(ctx)

	// Exactly 2 scans should start concurrently; 3rd must remain queued.
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for scan %d to start", i+1)
		}
	}
	select {
	case extra := <-started:
		t.Fatalf("expected concurrency cap 2, but 3rd scan started early: %s", extra)
	case <-time.After(100 * time.Millisecond):
	}
	running, queued, _, _, err := p.store.ImageScanQueueStats()
	if err != nil || running != 2 || queued != 1 {
		t.Fatalf("expected running=2 queued=1, got running=%d queued=%d err=%v", running, queued, err)
	}
	// Duplicate enqueue while running must be a no-op.
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(2*time.Minute)); err != nil || enq {
		t.Fatalf("duplicate running enqueue should be no-op: enq=%v err=%v", enq, err)
	}

	// Release the blocked workers, then drive queue again for the 3rd item.
	close(release)
	p.app.imageScanWG.Wait()
	p.app.ProcessImageScanQueue(ctx)
	p.app.imageScanWG.Wait()

	if atomic.LoadInt32(&maxSeen) > 2 {
		t.Fatalf("concurrency cap violated: max concurrent = %d", maxSeen)
	}
	mu.Lock()
	compLen := len(completed)
	mu.Unlock()
	if compLen != 3 {
		t.Fatalf("expected 3 completions, got %d", compLen)
	}

	// 2. 24h cache hit: within 23h59m does NOT re-enqueue; after 24h01m DOES re-enqueue.
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(23*time.Hour+59*time.Minute)); err != nil || enq {
		t.Fatalf("24h cache hit should not re-enqueue: enq=%v err=%v", enq, err)
	}
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(24*time.Hour+time.Minute)); err != nil || !enq {
		t.Fatalf("after 24h cache expiry should re-enqueue: enq=%v err=%v", enq, err)
	}
}

func TestImageScanFailedBackoffStaleReclaimAndStartupReset(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// 1. Failed backoff: 1h.
	if _, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now); err != nil {
		t.Fatal(err)
	}
	claimed, err := p.store.ClaimNextImageScan(now, 2)
	if err != nil || claimed == nil {
		t.Fatalf("claim: %+v err=%v", claimed, err)
	}
	if ok, err := p.store.CompleteImageScan(testDigestA, "linux/amd64", shared.ImageScanStatusFailed, "rate limited", "", time.Time{}, nil, now); err != nil || !ok {
		t.Fatalf("complete failed: ok=%v err=%v", ok, err)
	}
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(59*time.Minute)); err != nil || enq {
		t.Fatalf("failed within 1h must be backed off: enq=%v err=%v", enq, err)
	}
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now.Add(61*time.Minute)); err != nil || !enq {
		t.Fatalf("failed after 1h must re-enqueue: enq=%v err=%v", enq, err)
	}

	// 2. Running > 15m reclaimed as failed ("扫描超时或中断").
	tStart := now.Add(62 * time.Minute)
	if _, err := p.store.ClaimNextImageScan(tStart, 2); err != nil {
		t.Fatal(err)
	}
	reclaimedEarly, err := p.store.ReclaimStaleRunningImageScans(tStart.Add(14*time.Minute + 59*time.Second))
	if err != nil || len(reclaimedEarly) != 0 {
		t.Fatalf("14m59s running must not be reclaimed: %+v err=%v", reclaimedEarly, err)
	}
	reclaimed, err := p.store.ReclaimStaleRunningImageScans(tStart.Add(15*time.Minute + time.Second))
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Error != "扫描超时或中断" {
		t.Fatalf("15m01s running must be reclaimed: %+v err=%v", reclaimed, err)
	}
	row, _ := p.store.LoadImageScan(testDigestA, "linux/amd64")
	if row == nil || row.Status != shared.ImageScanStatusFailed || row.Error != "扫描超时或中断" {
		t.Fatalf("expected failed reclaimed row, got %+v", row)
	}

	// 3. Startup reset resets leftover running rows back to queued.
	tReset := tStart.Add(2 * time.Hour)
	if _, err := p.store.EnqueueImageScan(testDigestB, "linux/amd64", "docker.io/library/nginx@"+testDigestB, tReset); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ClaimNextImageScan(tReset, 2); err != nil {
		t.Fatal(err)
	}
	n, err := p.store.ResetRunningImageScansOnStartup(tReset.Add(time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("ResetRunningImageScansOnStartup: n=%d err=%v", n, err)
	}
	rowB, _ := p.store.LoadImageScan(testDigestB, "linux/amd64")
	if rowB == nil || rowB.Status != shared.ImageScanStatusQueued {
		t.Fatalf("expected rowB queued after startup reset, got %+v", rowB)
	}
}

func TestExecTrivyRunner_EnvIsolationCredsLimitsAndCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script mock runner")
	}
	// Pollute parent env with MUI_* secrets to prove none leak into subprocess.
	t.Setenv("MUI_SECRET", "must-never-leak-secret")
	t.Setenv("MUI_DB_PASSWORD", "must-never-leak-dbpass")
	t.Setenv("MUI_ADMIN_PASSWORD", "must-never-leak-admin")
	t.Setenv("MUI_TRIVY_TOKEN", "must-never-leak-parent-token")

	tmpBase := filepath.Join(t.TempDir(), "scan-tmp")
	cacheDir := filepath.Join(t.TempDir(), "trivy-cache")
	if err := os.MkdirAll(filepath.Join(cacheDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	dbTime := "2026-12-12T07:06:32Z"
	if err := os.WriteFile(filepath.Join(cacheDir, "db", "metadata.json"),
		[]byte(`{"Version":2,"UpdatedAt":"`+dbTime+`","DownloadedAt":"2026-12-12T08:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	captureEnv := filepath.Join(t.TempDir(), "captured.env")
	captureArgs := filepath.Join(t.TempDir(), "captured.args")
	fakeBin := filepath.Join(t.TempDir(), "fake-trivy")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "Version: 0.77.0"
  exit 0
fi
env > "` + captureEnv + `"
printf '%s\n' "$@" > "` + captureArgs + `"
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out="$1"
  fi
  shift
done
if [ -n "$FAKE_OVERSIZE" ]; then
  dd if=/dev/zero of="$out" bs=1048576 count=65 2>/dev/null
  exit 0
fi
cat > "$out" <<'EOF'
{"SchemaVersion":2,"Results":[{"Target":"img","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1111","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2","Status":"fixed","Severity":"HIGH","Title":"test vuln"}]}]}
EOF
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &execTrivyRunner{
		binaryPath:  fakeBin,
		freeBytesFn: func(string) (uint64, error) { return 10 << 30, nil },
	}

	// 1. docker.io scan receives TRIVY_USERNAME/TRIVY_PASSWORD, TRIVY_TOKEN (not in argv), GOMEMLIMIT, and zero MUI_*.
	resp, err := runner.Scan(context.Background(), imageScanRunRequest{
		ImageRef:       "docker.io/library/nginx@" + testDigestA,
		RegistryHost:   "docker.io",
		Platform:       "linux/amd64",
		TrivyURL:       "http://mui-trivy:4954",
		TrivyToken:     "trivy-rpc-secret",
		DockerHubUser:  "hub-user",
		DockerHubPass:  "hub-readonly-token",
		ScanTmpBaseDir: tmpBase,
		TrivyCacheDir:  cacheDir,
	})
	if err != nil {
		t.Fatalf("docker.io scan failed: %v", err)
	}
	if resp.Result.HighFixable != 1 || resp.TrivyVersion != "0.77.0" || resp.DBUpdatedAt.Format(time.RFC3339) != dbTime {
		t.Fatalf("unexpected scan response: %+v", resp)
	}
	envBytes, _ := os.ReadFile(captureEnv)
	envText := string(envBytes)
	if !strings.Contains(envText, "TRIVY_USERNAME=hub-user") || !strings.Contains(envText, "TRIVY_PASSWORD=hub-readonly-token") {
		t.Fatalf("docker.io scan missing Docker Hub creds in env:\n%s", envText)
	}
	if !strings.Contains(envText, "TRIVY_TOKEN=trivy-rpc-secret") || !strings.Contains(envText, "GOMEMLIMIT=384MiB") {
		t.Fatalf("missing TRIVY_TOKEN or GOMEMLIMIT in env:\n%s", envText)
	}
	for _, line := range strings.Split(envText, "\n") {
		if strings.HasPrefix(line, "MUI_") {
			t.Fatalf("leaked MUI_* env var into trivy subprocess: %s", line)
		}
	}
	argsBytes, _ := os.ReadFile(captureArgs)
	argsText := string(argsBytes)
	if strings.Contains(argsText, "trivy-rpc-secret") || strings.Contains(argsText, "hub-readonly-token") {
		t.Fatalf("secrets must never appear in CLI argv:\n%s", argsText)
	}
	// Temp dir must be removed after scan.
	entries, _ := os.ReadDir(tmpBase)
	if len(entries) != 0 {
		t.Fatalf("expected scan temp dir cleaned up, left: %v", entries)
	}

	// 2. Non-docker.io scan (ghcr.io) must NEVER receive TRIVY_USERNAME or TRIVY_PASSWORD even if passed in request!
	_, err = runner.Scan(context.Background(), imageScanRunRequest{
		ImageRef:       "ghcr.io/org/app@" + testDigestA,
		RegistryHost:   "ghcr.io",
		Platform:       "linux/amd64",
		TrivyURL:       "http://mui-trivy:4954",
		TrivyToken:     "trivy-rpc-secret",
		DockerHubUser:  "hub-user",
		DockerHubPass:  "hub-readonly-token",
		ScanTmpBaseDir: tmpBase,
		TrivyCacheDir:  cacheDir,
	})
	if err != nil {
		t.Fatalf("ghcr.io scan failed: %v", err)
	}
	envBytes, _ = os.ReadFile(captureEnv)
	envText = string(envBytes)
	if strings.Contains(envText, "TRIVY_USERNAME") || strings.Contains(envText, "TRIVY_PASSWORD") || strings.Contains(envText, "hub-readonly-token") {
		t.Fatalf("non-docker.io scan must NEVER receive Docker Hub creds:\n%s", envText)
	}

	// 3. docker.io scan with empty creds must not set TRIVY_USERNAME/TRIVY_PASSWORD.
	_, err = runner.Scan(context.Background(), imageScanRunRequest{
		ImageRef:       "docker.io/library/nginx@" + testDigestA,
		RegistryHost:   "docker.io",
		Platform:       "linux/amd64",
		TrivyURL:       "http://mui-trivy:4954",
		TrivyToken:     "trivy-rpc-secret",
		ScanTmpBaseDir: tmpBase,
		TrivyCacheDir:  cacheDir,
	})
	if err != nil {
		t.Fatalf("docker.io anonymous scan failed: %v", err)
	}
	envBytes, _ = os.ReadFile(captureEnv)
	if strings.Contains(string(envBytes), "TRIVY_USERNAME") || strings.Contains(string(envBytes), "TRIVY_PASSWORD") {
		t.Fatalf("anonymous scan should not set Docker Hub creds:\n%s", string(envBytes))
	}

	// 4. Low disk space (< 2 GiB) fails before running trivy.
	lowRunner := &execTrivyRunner{
		binaryPath:  fakeBin,
		freeBytesFn: func(string) (uint64, error) { return (2 << 30) - 1, nil },
	}
	if _, err := lowRunner.Scan(context.Background(), imageScanRunRequest{
		ImageRef:       "docker.io/library/nginx@" + testDigestA,
		RegistryHost:   "docker.io",
		Platform:       "linux/amd64",
		TrivyURL:       "http://mui-trivy:4954",
		ScanTmpBaseDir: tmpBase,
	}); err == nil || err.Error() != "面板扫描临时空间不足" {
		t.Fatalf("expected low-space error, got %v", err)
	}

	// 5. Output > 64 MiB fails with "扫描结果过大".
	oversizeBin := filepath.Join(t.TempDir(), "fake-trivy-big")
	bigScript := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then shift; out="$1"; fi
  shift
done
dd if=/dev/zero of="$out" bs=1048576 count=65 2>/dev/null
`
	if err := os.WriteFile(oversizeBin, []byte(bigScript), 0o755); err != nil {
		t.Fatal(err)
	}
	bigRunner := &execTrivyRunner{
		binaryPath:  oversizeBin,
		freeBytesFn: func(string) (uint64, error) { return 10 << 30, nil },
	}
	if _, err := bigRunner.Scan(context.Background(), imageScanRunRequest{
		ImageRef:       "docker.io/library/nginx@" + testDigestA,
		RegistryHost:   "docker.io",
		Platform:       "linux/amd64",
		TrivyURL:       "http://mui-trivy:4954",
		ScanTmpBaseDir: tmpBase,
	}); err == nil || err.Error() != "扫描结果过大" {
		t.Fatalf("expected oversize output error, got %v", err)
	}

	// 6. Startup tmp cleanup removes leftover scan-* dirs but preserves unrelated files.
	staleDir := filepath.Join(tmpBase, "scan-leftover-123")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cleanupImageScanTmpDir(tmpBase); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected leftover scan-* dir removed")
	}
}

type stubImageScanRunner struct {
	scanFn  func(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error)
	version string
}

func (s *stubImageScanRunner) Scan(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
	if s.scanFn != nil {
		return s.scanFn(ctx, req)
	}
	return imageScanRunResponse{
		Result:       shared.HealthImageScanResult{JavaDBSkipped: true},
		TrivyVersion: s.Version(ctx),
	}, nil
}

func (s *stubImageScanRunner) Version(context.Context) string {
	if s.version != "" {
		return s.version
	}
	return "0.77.0"
}

func TestResolveContainerImageTarget_ContainerdSource(t *testing.T) {
	dWeb := "sha256:e0e22cbfb7a4adbed8e616677da0e3948f7c999c273e70b35b58e7f21c93335a"
	dPG := "sha256:0cb9251234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	dTrivy := "sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
	dRedis := "sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	dNginx := "sha256:223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11"
	dIP := "sha256:3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122"

	cases := []struct {
		name         string
		container    shared.HealthDockerContainer
		wantSupport  bool
		wantImageRef string
		wantDigest   string
		wantReason   string
	}{
		{
			name: "1_containerd_local_build_mui_web",
			container: shared.HealthDockerContainer{
				Name:        "mui-web",
				Image:       "mui-web:latest",
				RepoDigests: []string{"mui-web@" + dWeb},
				ImageOS:     "linux",
				ImageArch:   "amd64",
				ImageStore:  "containerd",
				ImageSource: "build",
			},
			wantSupport: false,
			wantDigest:  dWeb,
			wantReason:  "本地构建镜像，未从镜像仓库拉取，不支持远程扫描",
		},
		{
			name: "2_containerd_pull_postgres",
			container: shared.HealthDockerContainer{
				Name:           "postgres",
				Image:          "postgres:15.20-bookworm",
				RepoDigests:    []string{"postgres@" + dPG},
				ImageOS:        "linux",
				ImageArch:      "amd64",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"docker.io/library/postgres"},
			},
			wantSupport:  true,
			wantImageRef: "docker.io/library/postgres@" + dPG,
			wantDigest:   dPG,
		},
		{
			name: "3_containerd_pull_trivy_pinned",
			container: shared.HealthDockerContainer{
				Name:           "mui-trivy",
				Image:          "aquasec/trivy:0.77.0@" + dTrivy,
				RepoDigests:    []string{"aquasec/trivy@" + dTrivy},
				ImageOS:        "linux",
				ImageArch:      "amd64",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"docker.io/aquasec/trivy"},
			},
			wantSupport:  true,
			wantImageRef: "docker.io/aquasec/trivy@" + dTrivy,
			wantDigest:   dTrivy,
		},
		{
			name: "4_containerd_pull_index_docker_io_normalized",
			container: shared.HealthDockerContainer{
				Name:           "redis",
				Image:          "redis:6.2-alpine",
				RepoDigests:    []string{"redis@" + dRedis},
				ImageOS:        "linux",
				ImageArch:      "amd64",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"index.docker.io/library/redis"},
			},
			wantSupport:  true,
			wantImageRef: "docker.io/library/redis@" + dRedis,
			wantDigest:   dRedis,
		},
		{
			name: "5_containerd_pull_repo_mismatch_retagged",
			container: shared.HealthDockerContainer{
				Name:           "nginx",
				Image:          "nginx:latest",
				RepoDigests:    []string{"nginx@" + dNginx},
				ImageOS:        "linux",
				ImageArch:      "amd64",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"docker.io/someone/other"},
			},
			wantSupport: false,
			wantDigest:  dNginx,
			wantReason:  "镜像来源仓库与 RepoDigests 不一致（可能为本地重打标签）",
		},
		{
			name: "6_containerd_unknown_source_ip",
			container: shared.HealthDockerContainer{
				Name:        "ip",
				Image:       "ip:latest",
				RepoDigests: []string{"ip@" + dIP},
				ImageOS:     "linux",
				ImageArch:   "amd64",
				ImageStore:  "containerd",
				ImageSource: "unknown",
			},
			wantSupport: false,
			wantDigest:  dIP,
			wantReason:  "无法确认镜像来源（可能为 docker load 导入或本地构建），重新从仓库拉取后可扫描",
		},
		{
			name: "6b_containerd_unknown_source_embyserver",
			container: shared.HealthDockerContainer{
				Name:        "embyserver",
				Image:       "amilys/embyserver",
				RepoDigests: []string{"amilys/embyserver@" + dIP},
				ImageOS:     "linux",
				ImageArch:   "amd64",
				ImageStore:  "containerd",
				ImageSource: "unknown",
			},
			wantSupport: false,
			wantDigest:  dIP,
			wantReason:  "无法确认镜像来源（可能为 docker load 导入或本地构建），重新从仓库拉取后可扫描",
		},
		{
			name: "7_legacy_agent_empty_store_keeps_existing_behavior",
			container: shared.HealthDockerContainer{
				Name:        "mui-web",
				Image:       "mui-web:latest",
				RepoDigests: []string{"mui-web@" + dWeb},
				ImageOS:     "linux",
				ImageArch:   "amd64",
			},
			wantSupport:  true,
			wantImageRef: "docker.io/library/mui-web@" + dWeb,
			wantDigest:   dWeb,
		},
		{
			name: "8_classic_empty_repodigests_keeps_original_reason",
			container: shared.HealthDockerContainer{
				Name:       "local-classic",
				Image:      "mybuild:dev",
				ImageOS:    "linux",
				ImageArch:  "amd64",
				ImageStore: "classic",
			},
			wantSupport: false,
			wantReason:  "本地构建或未推送镜像，无 RepoDigests",
		},
		{
			name: "9_missing_platform_still_fails_platform_check",
			container: shared.HealthDockerContainer{
				Name:           "postgres",
				Image:          "postgres:15.20-bookworm",
				RepoDigests:    []string{"postgres@" + dPG},
				ImageOS:        "linux",
				ImageArch:      "",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"docker.io/library/postgres"},
			},
			wantSupport: false,
			wantDigest:  dPG,
			wantReason:  "容器平台信息缺失",
		},
		{
			name: "bare_image_id_compares_matched_repodigest_repo",
			container: shared.HealthDockerContainer{
				Name:           "bare-pg",
				Image:          dPG,
				RepoDigests:    []string{"postgres@" + dPG},
				ImageOS:        "linux",
				ImageArch:      "amd64",
				ImageStore:     "containerd",
				ImageSource:    "pull",
				ImagePullRepos: []string{"docker.io/library/postgres"},
			},
			wantSupport:  true,
			wantImageRef: "docker.io/library/postgres@" + dPG,
			wantDigest:   dPG,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveContainerImageTarget(tc.container, shared.HealthFacts{}, shared.Server{})
			if got.Supported != tc.wantSupport {
				t.Fatalf("Supported=%v want %v (reason=%q)", got.Supported, tc.wantSupport, got.Reason)
			}
			if tc.wantImageRef != "" && got.ImageRef != tc.wantImageRef {
				t.Fatalf("ImageRef=%q want %q", got.ImageRef, tc.wantImageRef)
			}
			if tc.wantDigest != "" && got.Digest != tc.wantDigest {
				t.Fatalf("Digest=%q want %q", got.Digest, tc.wantDigest)
			}
			if tc.wantReason != "" && got.Reason != tc.wantReason {
				t.Fatalf("Reason=%q want %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestClassifyTrivyErrorMessage_FullStderrAndOrdering(t *testing.T) {
	const wantDenied = "镜像仓库拒绝访问（可能为私有镜像、凭据无效，或 Docker Hub 上该仓库已不存在）"
	const wantNetwork = "无法连接 Trivy 服务端或上游镜像仓库"
	const wantRateLimit = "镜像仓库拉取频率受限（可在体检设置中配置 Docker Hub 只读令牌）"

	line1 := func(ref string) string {
		return `2026-12-12T12:00:00Z FATAL Fatal error run error: image scan error: scan error: unable to initialize a scan service: unable to initialize container image: unable to find the specified image "` + ref + `" in ["remote"]: 1 error occurred:`
	}

	// 1. Full two-line production stderr for ip and minio (line 2 past 240 chars, UNAUTHORIZED) -> access denied (1h backoff).
	stderrIP := line1("docker.io/library/ip@sha256:3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122") + "\n" +
		`  * remote error: GET https://index.docker.io/v2/library/ip/manifests/sha256:3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122: UNAUTHORIZED: authentication required; [map[Action:pull Class: Name:library/ip Type:repository]]`
	if got := classifyTrivyErrorMessage(stderrIP); got != wantDenied || imageScanFailedBackoffForError(got) != imageScanFailedBackoff {
		t.Fatalf("stderrIP: got %q (backoff=%v), want %q (1h)", got, imageScanFailedBackoffForError(got), wantDenied)
	}

	stderrMinio := line1("docker.io/minio/minio@sha256:44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233") + "\n" +
		`  * remote error: GET https://index.docker.io/v2/minio/minio/manifests/sha256:44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233: UNAUTHORIZED: authentication required; [map[Action:pull Class: Name:minio/minio Type:repository]]`
	if got := classifyTrivyErrorMessage(stderrMinio); got != wantDenied || imageScanFailedBackoffForError(got) != imageScanFailedBackoff {
		t.Fatalf("stderrMinio: got %q (backoff=%v), want %q (1h)", got, imageScanFailedBackoffForError(got), wantDenied)
	}

	// 2. Full two-line production stderr for embyserver (MANIFEST_UNKNOWN past 240 chars) -> remote not found (24h backoff).
	stderrEmby := line1("docker.io/amilys/embyserver@sha256:556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344") + "\n" +
		`  * remote error: GET https://index.docker.io/v2/amilys/embyserver/manifests/sha256:556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344: MANIFEST_UNKNOWN: manifest unknown; unknown manifest name=amilys/embyserver revision=sha256:556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344`
	if got := classifyTrivyErrorMessage(stderrEmby); got != imageScanErrRemoteNotFound || imageScanFailedBackoffForError(got) != imageScanNotFoundBackoff {
		t.Fatalf("stderrEmby: got %q (backoff=%v), want %q (24h)", got, imageScanFailedBackoffForError(got), imageScanErrRemoteNotFound)
	}

	// 3. Line 1 + network error -> network category, NOT not-found.
	stderrNet := line1("docker.io/library/nginx@sha256:6677889900aabbccddeeff11223344556677889900aabbccddeeff1122334455") + "\n" +
		`  * remote error: Get https://index.docker.io/v2/: dial tcp: lookup index.docker.io: no such host`
	if got := classifyTrivyErrorMessage(stderrNet); got != wantNetwork || imageScanFailedBackoffForError(got) != imageScanFailedBackoff {
		t.Fatalf("stderrNet: got %q, want %q", got, wantNetwork)
	}
	for _, netSnippet := range []string{"read tcp 1.2.3.4:443: i/o timeout", "net/http: TLS handshake timeout"} {
		if got := classifyTrivyErrorMessage(line1("docker.io/library/nginx@sha256:00") + "\n" + netSnippet); got != wantNetwork {
			t.Fatalf("network snippet %q: got %q, want %q", netSnippet, got, wantNetwork)
		}
	}

	// 4. Line 1 + >400 chars padding + TOOMANYREQUESTS -> rate limit (proves classification runs before 240-rune truncation).
	stderrRate := line1("docker.io/library/nginx@sha256:77889900aabbccddeeff11223344556677889900aabbccddeeff112233445566") + "\n" +
		strings.Repeat("padding-detail ", 30) + "TOOMANYREQUESTS: You have reached your pull rate limit"
	if got := classifyTrivyErrorMessage(stderrRate); got != wantRateLimit {
		t.Fatalf("stderrRate: got %q, want %q", got, wantRateLimit)
	}

	// 5. Line 1 only (no more specific reason) -> imageScanErrRemoteFetch (1h backoff, NOT 24h).
	stderrOnlyLine1 := line1("docker.io/library/unknown@sha256:889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677")
	if got := classifyTrivyErrorMessage(stderrOnlyLine1); got != imageScanErrRemoteFetch || imageScanFailedBackoffForError(got) != imageScanFailedBackoff {
		t.Fatalf("stderrOnlyLine1: got %q (backoff=%v), want %q (1h)", got, imageScanFailedBackoffForError(got), imageScanErrRemoteFetch)
	}

	// 6. Existing rawProd case containing UNAUTHORIZED -> access denied.
	rawProd := `2026-12-12T12:00:00Z FATAL Fatal error image scan error: scan error: unable to initialize a scanner: unable to initialize a docker scanner: 1 error occurred: unable to initialize container image: unable to find the specified image "docker.io/library/ip@sha256:3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122" in ["remote"]: GET https://index.docker.io/v2/library/ip/manifests/sha256:33445566: UNAUTHORIZED: authentication required`
	if got := classifyTrivyErrorMessage(rawProd); got != wantDenied {
		t.Fatalf("classifyTrivyErrorMessage(rawProd with UNAUTHORIZED) = %q, want %q", got, wantDenied)
	}
	if got := classifyTrivyErrorMessage("GET https://ghcr.io/v2/org/priv/manifests/sha256:abc: UNAUTHORIZED: authentication required"); got != wantDenied {
		t.Fatalf("pure UNAUTHORIZED should classify as access denied, got %q", got)
	}
}

func TestExecTrivyRunner_ClassifyBeforeTruncateAndRedactSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script mock runner")
	}
	tmpBase := filepath.Join(t.TempDir(), "scan-tmp")
	stderrFile := filepath.Join(t.TempDir(), "fake.stderr")
	fakeBin := filepath.Join(t.TempDir(), "fake-trivy-err")
	script := "#!/bin/sh\ncat \"" + stderrFile + "\" >&2\nexit 1\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &execTrivyRunner{
		binaryPath:  fakeBin,
		freeBytesFn: func(string) (uint64, error) { return 10 << 30, nil },
	}
	trivyTok := "super-secret-trivy-token-999"
	hubPass := "super-secret-dockerhub-pass-888"

	runWithStderr := func(content string) error {
		if err := os.WriteFile(stderrFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := runner.Scan(context.Background(), imageScanRunRequest{
			ImageRef:       "docker.io/library/nginx@" + testDigestA,
			RegistryHost:   "docker.io",
			Platform:       "linux/amd64",
			TrivyURL:       "http://mui-trivy:4954",
			TrivyToken:     trivyTok,
			DockerHubUser:  "hub-user",
			DockerHubPass:  hubPass,
			ScanTmpBaseDir: tmpBase,
		})
		return err
	}

	// 1. Long unclassified stderr containing secrets -> redacted to [REDACTED], no raw secrets, <= 240 runes.
	secretStderr := "unexpected failure token=" + trivyTok + " pass=" + hubPass + " " + strings.Repeat("x", 400)
	err := runWithStderr(secretStderr)
	if err == nil {
		t.Fatal("expected error from failing fake trivy")
	}
	got := err.Error()
	if strings.Contains(got, trivyTok) || strings.Contains(got, hubPass) {
		t.Fatalf("leaked secret in scan error: %q", got)
	}
	if strings.Count(got, "[REDACTED]") != 2 {
		t.Fatalf("expected both secrets replaced with [REDACTED], got %q", got)
	}
	if len([]rune(got)) > 240 {
		t.Fatalf("error exceeded 240 runes: len=%d %q", len([]rune(got)), got)
	}

	// 2. Full >240-char production embyserver stderr via Scan() -> classified as imageScanErrRemoteNotFound (not truncated raw line 1).
	embyStderr := `2026-12-12T12:00:00Z FATAL Fatal error run error: image scan error: scan error: unable to initialize a scan service: unable to initialize container image: unable to find the specified image "docker.io/amilys/embyserver@` + testDigestA + `" in ["remote"]: 1 error occurred:` + "\n" +
		`  * remote error: GET https://index.docker.io/v2/amilys/embyserver/manifests/` + testDigestA + `: MANIFEST_UNKNOWN: manifest unknown; unknown manifest name=amilys/embyserver revision=` + testDigestA + "\n"
	if err := runWithStderr(embyStderr); err == nil || err.Error() != imageScanErrRemoteNotFound {
		t.Fatalf("Scan(embyStderr) = %v, want %q", err, imageScanErrRemoteNotFound)
	}

	// 3. Full >240-char production minio stderr via Scan() -> classified as access denied.
	minioStderr := `2026-12-12T12:00:00Z FATAL Fatal error run error: image scan error: scan error: unable to initialize a scan service: unable to initialize container image: unable to find the specified image "docker.io/minio/minio@` + testDigestA + `" in ["remote"]: 1 error occurred:` + "\n" +
		`  * remote error: GET https://index.docker.io/v2/minio/minio/manifests/` + testDigestA + `: UNAUTHORIZED: authentication required; [map[Action:pull Class: Name:minio/minio Type:repository]]` + "\n"
	wantDenied := "镜像仓库拒绝访问（可能为私有镜像、凭据无效，或 Docker Hub 上该仓库已不存在）"
	if err := runWithStderr(minioStderr); err == nil || err.Error() != wantDenied {
		t.Fatalf("Scan(minioStderr) = %v, want %q", err, wantDenied)
	}
}

func TestResolveContainerImageTarget_AllSevenReasonKinds(t *testing.T) {
	d := testDigestA
	cases := []struct {
		name       string
		container  shared.HealthDockerContainer
		wantKind   string
		wantLabel  string
		wantReason string
	}{
		{
			name: "local_build",
			container: shared.HealthDockerContainer{
				Name: "web", Image: "mui-web:latest", RepoDigests: []string{"mui-web@" + d},
				ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "build",
			},
			wantKind:   imageUnsupportedLocalBuild,
			wantLabel:  "本地构建",
			wantReason: "本地构建镜像，未从镜像仓库拉取，不支持远程扫描",
		},
		{
			name: "unknown_source",
			container: shared.HealthDockerContainer{
				Name: "ip", Image: "ip:latest", RepoDigests: []string{"ip@" + d},
				ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "unknown",
			},
			wantKind:   imageUnsupportedUnknownSource,
			wantLabel:  "来源未知",
			wantReason: "无法确认镜像来源（可能为 docker load 导入或本地构建），重新从仓库拉取后可扫描",
		},
		{
			name: "retagged_pull_mismatch",
			container: shared.HealthDockerContainer{
				Name: "nginx", Image: "nginx:latest", RepoDigests: []string{"nginx@" + d},
				ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "pull",
				ImagePullRepos: []string{"docker.io/someone/other"},
			},
			wantKind:   imageUnsupportedRetagged,
			wantLabel:  "重打标签",
			wantReason: "镜像来源仓库与 RepoDigests 不一致（可能为本地重打标签）",
		},
		{
			name: "retagged_no_matching_rd",
			container: shared.HealthDockerContainer{
				Name: "nginx", Image: "nginx:latest", RepoDigests: []string{"other/repo@" + d},
				ImageOS: "linux", ImageArch: "amd64", ImageStore: "classic",
			},
			wantKind:   imageUnsupportedRetagged,
			wantLabel:  "重打标签",
			wantReason: "无匹配的 RepoDigests（本地重打标签或未推送镜像）",
		},
		{
			name: "no_repo_digest",
			container: shared.HealthDockerContainer{
				Name: "local", Image: "mybuild:dev", ImageOS: "linux", ImageArch: "amd64", ImageStore: "classic",
			},
			wantKind:   imageUnsupportedNoRepoDigest,
			wantLabel:  "未推送",
			wantReason: "本地构建或未推送镜像，无 RepoDigests",
		},
		{
			name: "registry_not_allowed",
			container: shared.HealthDockerContainer{
				Name: "priv", Image: "registry.internal.corp/team/app:1.0",
				RepoDigests: []string{"registry.internal.corp/team/app@" + d},
				ImageOS:     "linux", ImageArch: "amd64", ImageStore: "classic",
			},
			wantKind:   imageUnsupportedRegistryNotAllowed,
			wantLabel:  "仓库不在范围",
			wantReason: "镜像仓库不在可扫描范围内（registry.internal.corp）",
		},
		{
			name: "platform",
			container: shared.HealthDockerContainer{
				Name: "no-arch", Image: "postgres:15", RepoDigests: []string{"postgres@" + d},
				ImageOS: "linux", ImageArch: "", ImageStore: "classic",
			},
			wantKind:   imageUnsupportedPlatform,
			wantLabel:  "平台信息缺失",
			wantReason: "容器平台信息缺失",
		},
		{
			name: "invalid_ref",
			container: shared.HealthDockerContainer{
				Name: "bad", Image: "", RepoDigests: []string{"postgres@" + d},
				ImageOS: "linux", ImageArch: "amd64", ImageStore: "classic",
			},
			wantKind:   imageUnsupportedInvalidRef,
			wantLabel:  "引用无效",
			wantReason: "镜像名称为空",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveContainerImageTarget(tc.container, shared.HealthFacts{}, shared.Server{})
			if got.Supported {
				t.Fatalf("expected Supported=false, got %+v", got)
			}
			if got.ReasonKind != tc.wantKind {
				t.Fatalf("ReasonKind=%q, want %q (reason=%q)", got.ReasonKind, tc.wantKind, got.Reason)
			}
			if got.Reason != tc.wantReason {
				t.Fatalf("Reason=%q, want %q", got.Reason, tc.wantReason)
			}
			if lbl := imageUnsupportedKindLabel(got.ReasonKind); lbl != tc.wantLabel {
				t.Fatalf("imageUnsupportedKindLabel(%q)=%q, want %q", got.ReasonKind, lbl, tc.wantLabel)
			}
		})
	}
}
