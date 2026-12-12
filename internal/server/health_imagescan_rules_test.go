package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mui/internal/shared"
)

func testDockerContainer(name, image, digest string, exposed bool) shared.HealthDockerContainer {
	c := shared.HealthDockerContainer{
		ID:          "cid-" + name,
		Name:        name,
		Image:       image,
		RepoDigests: []string{strings.Split(image, ":")[0] + "@" + digest},
		ImageOS:     "linux",
		ImageArch:   "amd64",
	}
	if exposed {
		c.Ports = []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Proto: "tcp"}}
	} else {
		c.Ports = []shared.HealthDockerPort{{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80, Proto: "tcp"}}
	}
	return c
}

func TestEvalImageVuln_SeverityExposurePendingAndRemediation(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	baseCtx := healthEvalContext{
		Now:              now,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		VersionData:      buildVersionDataSnapshot(nil, loadBuiltinVersionData()),
	}

	makeFacts := func(containers ...shared.HealthDockerContainer) shared.HealthFacts {
		return shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Version:       "27.3.1",
				Containers:    containers,
			},
		}
	}

	// 1. Public container + fixable critical -> fail, high.
	cPub := testDockerContainer("web", "nginx:1.26.2", testDigestA, true)
	ctx := baseCtx
	ctx.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 2, Medium: 3, Low: 4, Total: 10, JavaDBSkipped: true},
		},
	}
	res := evalImageVuln(makeFacts(cPub), ctx)
	if res.Status != shared.HealthStatusFail || res.Severity != shared.HealthSeverityHigh {
		t.Fatalf("public + fixable critical want fail/high, got %s/%s (%s)", res.Status, res.Severity, res.Summary)
	}
	if res.Remediation == nil || !strings.Contains(res.Remediation.Debian, "上游最新小版本为") || !strings.Contains(res.Remediation.Debian, "重新体检确认漏洞是否已修复") {
		t.Fatalf("expected B2-2 upstream latest remediation hint for nginx, got %+v", res.Remediation)
	}

	// 2. Non-public container + fixable critical -> fail, medium.
	cPriv := testDockerContainer("db-internal", "ghcr.io/custom/service:1.0", testDigestA, false)
	cPriv.RepoDigests = []string{"ghcr.io/custom/service@" + testDigestA}
	resPriv := evalImageVuln(makeFacts(cPriv), ctx)
	if resPriv.Status != shared.HealthStatusFail || resPriv.Severity != shared.HealthSeverityMedium {
		t.Fatalf("private + fixable critical want fail/medium, got %s/%s", resPriv.Status, resPriv.Severity)
	}
	if resPriv.Remediation == nil || !strings.Contains(resPriv.Remediation.Debian, "docker compose pull && docker compose up -d") {
		t.Fatalf("expected generic compose pull remediation for untracked image, got %+v", resPriv.Remediation)
	}

	// 3. Public container + fixable high (0 critical) -> fail, medium.
	ctxHigh := baseCtx
	ctxHigh.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{CriticalFixable: 0, HighFixable: 3, Total: 3, JavaDBSkipped: true},
		},
	}
	resHigh := evalImageVuln(makeFacts(cPub), ctxHigh)
	if resHigh.Status != shared.HealthStatusFail || resHigh.Severity != shared.HealthSeverityMedium {
		t.Fatalf("public + fixable high want fail/medium, got %s/%s", resHigh.Status, resHigh.Severity)
	}

	// 4. Only unfixed critical/high + medium/low -> pass with counts in Actual.
	ctxUnfixed := baseCtx
	ctxUnfixed.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{CriticalUnfixed: 2, HighUnfixed: 4, Medium: 5, Low: 6, Total: 17, JavaDBSkipped: true},
		},
	}
	resUnfixed := evalImageVuln(makeFacts(cPub), ctxUnfixed)
	if resUnfixed.Status != shared.HealthStatusPass {
		t.Fatalf("unfixed/medium/low only want pass, got %s (%s)", resUnfixed.Status, resUnfixed.Summary)
	}
	if !strings.Contains(resUnfixed.Actual, "无修复版本 严重 2 / 高危 4") || !strings.Contains(resUnfixed.Actual, "中危 5 / 低危 6") {
		t.Fatalf("expected counts in Actual, got %q", resUnfixed.Actual)
	}

	// 5. Scanning in progress -> unknown + ImageScanPending=true, MUST NOT trigger 1/3 incomplete grade.
	ctxPending := baseCtx
	ctxPending.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusRunning,
		},
	}
	resPending := evalImageVuln(makeFacts(cPub), ctxPending)
	if resPending.Status != shared.HealthStatusUnknown || !resPending.ImageScanPending || !strings.Contains(resPending.Summary, "镜像漏洞扫描中（1 个镜像）") {
		t.Fatalf("scanning in progress want unknown+pending, got %+v", resPending)
	}
	// Only 2 applicable checks: 1 pass + 1 image.vuln(pending) = 50% unknown, yet grade MUST stay "good"!
	grade, _, incReason := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "patch.security", Status: shared.HealthStatusPass, Severity: shared.HealthSeverityHigh},
		resPending,
	})
	if grade != shared.HealthGradeGood || incReason != "" {
		t.Fatalf("scanning image.vuln must NOT trigger 1/3 incomplete rule: grade=%s reason=%q", grade, incReason)
	}

	// 6. Partial finished: container 1 has fixable high, container 2 still scanning -> fail immediately!
	c2 := testDockerContainer("cache", "redis:7.2.4", testDigestB, false)
	ctxPartial := baseCtx
	ctxPartial.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{HighFixable: 1, Total: 1, JavaDBSkipped: true},
		},
		{Digest: testDigestB, Platform: "linux/amd64"}: {
			Digest: testDigestB, Platform: "linux/amd64", Status: shared.ImageScanStatusQueued,
		},
	}
	resPartial := evalImageVuln(makeFacts(cPub, c2), ctxPartial)
	if resPartial.Status != shared.HealthStatusFail || resPartial.Severity != shared.HealthSeverityMedium {
		t.Fatalf("partial finished with vuln want fail/medium, got %s/%s", resPartial.Status, resPartial.Severity)
	}

	// 7. image.scan_failed: one failed + one unsupported -> fail/info with ONLY failed item;
	//    unsupported item moves to image.vuln.ImageUnsupportedRows; all done -> pass.
	cLocal := shared.HealthDockerContainer{Name: "custom-local", Image: "mybuild:dev", ImageOS: "linux", ImageArch: "amd64"}
	ctxFail := baseCtx
	ctxFail.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}: {
			Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusFailed, Error: "镜像仓库拒绝访问",
		},
	}
	resScanFail := evalImageScanFailed(makeFacts(cPub, cLocal), ctxFail)
	if resScanFail.Status != shared.HealthStatusFail || resScanFail.Severity != shared.HealthSeverityInfo {
		t.Fatalf("image.scan_failed want fail/info, got %s/%s", resScanFail.Status, resScanFail.Severity)
	}
	if resScanFail.Summary != "1 个容器镜像扫描失败" {
		t.Fatalf("unexpected image.scan_failed Summary: %q", resScanFail.Summary)
	}
	if !strings.Contains(resScanFail.Actual, "web（nginx:1.26.2）：镜像仓库拒绝访问") || strings.Contains(resScanFail.Actual, "custom-local") {
		t.Fatalf("unexpected image.scan_failed Actual (must exclude unsupported): %q", resScanFail.Actual)
	}
	resScanOK := evalImageScanFailed(makeFacts(cPub), ctx)
	if resScanOK.Status != shared.HealthStatusPass {
		t.Fatalf("all done image.scan_failed want pass, got %s", resScanOK.Status)
	}
}

func TestImageScanDisabledAndUnconfiguredDegradeToNA(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	var runnerCalls int32
	p.app.imageScanRunner = &stubImageScanRunner{
		scanFn: func(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
			atomic.AddInt32(&runnerCalls, 1)
			return imageScanRunResponse{}, nil
		},
	}

	facts := cleanPhaseCFacts(now)
	facts.Exposure.UFWRules = append(facts.Exposure.UFWRules, shared.HealthUFWRule{
		RuleNumber: 2, To: "8080/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere",
		PortFrom: 8080, PortTo: 8080, Protos: []string{"tcp"},
	})
	facts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Containers:    []shared.HealthDockerContainer{testDockerContainer("web", "ghcr.io/acme/web:2.0.0", testDigestA, true)},
	}

	// Case A: MUI_TRIVY_URL empty -> both image.vuln & image.scan_failed are na, nothing enqueued, runner never called.
	p.app.trivyURL = ""
	srv := seedHealthServerAndUpload(t, p, "srv-trivy-off", "tok-off", facts, now, "50000000000000000000000000000001")
	p.app.ProcessImageScanQueue(context.Background())
	p.app.imageScanWG.Wait()

	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get report: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)
	byID := map[string]shared.HealthCheckResult{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["image.vuln"].Status != shared.HealthStatusNA || byID["image.vuln"].Summary != imageScanNotDeployedSummary {
		t.Fatalf("unconfigured image.vuln want na/%q, got %+v", imageScanNotDeployedSummary, byID["image.vuln"])
	}
	if byID["image.scan_failed"].Status != shared.HealthStatusNA || byID["image.scan_failed"].Summary != imageScanNotDeployedSummary {
		t.Fatalf("unconfigured image.scan_failed want na/%q, got %+v", imageScanNotDeployedSummary, byID["image.scan_failed"])
	}
	if row, _ := p.store.LoadImageScan(testDigestA, "linux/amd64"); row != nil {
		t.Fatalf("unconfigured must not enqueue scan row, got %+v", row)
	}
	if atomic.LoadInt32(&runnerCalls) != 0 {
		t.Fatalf("runner must not be called when unconfigured, got %d", runnerCalls)
	}

	// Case B: MUI_TRIVY_URL set, but ImageScanEnabled=false in settings -> na ("已在设置中关闭"), not enqueued, runner not called.
	p.app.trivyURL = "http://mui-trivy:4954"
	disabled := false
	code, resp := healthAPICall(p, "PUT", "/api/settings/health", map[string]any{"imageScanEnabled": disabled})
	if code != 200 {
		t.Fatalf("disable image scan setting: %d %s", code, resp)
	}
	uploadHealthFactsForServer(t, p, srv.ID, "tok-off", facts, now.Add(time.Minute), "50000000000000000000000000000002")
	p.app.ProcessImageScanQueue(context.Background())
	p.app.imageScanWG.Wait()

	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	_ = json.Unmarshal([]byte(body), &rep)
	byID = map[string]shared.HealthCheckResult{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["image.vuln"].Status != shared.HealthStatusNA || byID["image.vuln"].Summary != imageScanDisabledSummary {
		t.Fatalf("disabled image.vuln want na/%q, got %+v", imageScanDisabledSummary, byID["image.vuln"])
	}
	if byID["image.scan_failed"].Status != shared.HealthStatusNA || byID["image.scan_failed"].Summary != imageScanDisabledSummary {
		t.Fatalf("disabled image.scan_failed want na/%q, got %+v", imageScanDisabledSummary, byID["image.scan_failed"])
	}
	if row, _ := p.store.LoadImageScan(testDigestA, "linux/amd64"); row != nil {
		t.Fatalf("disabled setting must not enqueue scan row, got %+v", row)
	}
	if atomic.LoadInt32(&runnerCalls) != 0 {
		t.Fatalf("runner must not be called when disabled, got %d", runnerCalls)
	}
}

func TestImageScanMultiServerWriteback409AndEnrollGeneration(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }
	p.app.trivyURL = "http://mui-trivy:4954"
	p.app.trivyToken = "writeback-test-token"

	var scanCount int32
	p.app.imageScanRunner = &stubImageScanRunner{
		scanFn: func(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
			atomic.AddInt32(&scanCount, 1)
			return imageScanRunResponse{
				Result: shared.HealthImageScanResult{
					CriticalFixable: 1,
					HighFixable:     2,
					Total:           3,
					JavaDBSkipped:   true,
					Findings: []shared.HealthImageVulnItem{
						{ID: "CVE-2025-0838", PkgName: "libabsl", InstalledVersion: "1.0", FixedVersion: "1.1", Severity: "critical", Title: "critical fixable"},
					},
				},
				TrivyVersion: "0.77.0",
				DBUpdatedAt:  now.Add(-time.Hour),
			}, nil
		},
	}

	facts := cleanPhaseCFacts(now)
	facts.Exposure.UFWRules = append(facts.Exposure.UFWRules, shared.HealthUFWRule{
		RuleNumber: 2, To: "8080/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere",
		PortFrom: 8080, PortTo: 8080, Protos: []string{"tcp"},
	})
	facts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Containers:    []shared.HealthDockerContainer{testDockerContainer("web", "ghcr.io/acme/web:2.0.0", testDigestA, true)},
	}

	// Three servers upload reports referencing the exact same (testDigestA, linux/amd64).
	srv1 := seedHealthServerAndUpload(t, p, "srv-wb-1", "tok-wb-1", facts, now, "51000000000000000000000000000001")
	srv2 := seedHealthServerAndUpload(t, p, "srv-wb-2", "tok-wb-2", facts, now, "51000000000000000000000000000002")
	srv3 := seedHealthServerAndUpload(t, p, "srv-wb-3", "tok-wb-3", facts, now, "51000000000000000000000000000003")

	// Re-enroll srv3 (bump its EnrollGeneration) BEFORE scan finishes so srv3's
	// old report belongs to a previous EnrollGeneration and MUST NOT be written back.
	srv3Cur, err := p.store.Server(srv3.ID)
	if err != nil {
		t.Fatal(err)
	}
	srv3Cur.EnrollGeneration++
	if err := p.store.PutServer(srv3Cur); err != nil {
		t.Fatal(err)
	}

	// Capture srv1's pre-writeback reportVersion while scanning is pending.
	code, body1Before := healthAPICall(p, "GET", "/api/servers/"+srv1.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get srv1 before: %d %s", code, body1Before)
	}
	var rep1Before shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body1Before), &rep1Before)
	if rep1Before.ImageScanPendingCount != 1 || rep1Before.Grade == shared.HealthGradeHigh || rep1Before.Grade == shared.HealthGradeIncomplete {
		t.Fatalf("expected pending=1 and non-high/non-incomplete grade before writeback, got pending=%d grade=%s", rep1Before.ImageScanPendingCount, rep1Before.Grade)
	}
	foundPendingCheck := false
	for _, c := range rep1Before.Checks {
		if c.ID == "image.vuln" && c.Status == shared.HealthStatusUnknown && c.ImageScanPending {
			foundPendingCheck = true
		}
	}
	if !foundPendingCheck {
		t.Fatalf("expected image.vuln unknown+pending before writeback")
	}

	// Execute queued image scan ONCE and trigger writeback.
	p.app.ProcessImageScanQueue(context.Background())
	p.app.imageScanWG.Wait()

	if got := atomic.LoadInt32(&scanCount); got != 1 {
		t.Fatalf("expected deduplicated scan count 1 across 3 servers, got %d", got)
	}

	// Verify both srv1 and srv2 updated in storage, grade became high, and reportVersion changed.
	for _, srvID := range []string{srv1.ID, srv2.ID} {
		code, body := healthAPICall(p, "GET", "/api/servers/"+srvID+"/health", nil)
		if code != 200 {
			t.Fatalf("get %s after writeback: %d %s", srvID, code, body)
		}
		var rep shared.ServerHealthReport
		_ = json.Unmarshal([]byte(body), &rep)
		if rep.Grade != shared.HealthGradeHigh || rep.ImageScanPendingCount != 0 {
			t.Fatalf("%s expected high grade & pending=0 after writeback, got grade=%s pending=%d", srvID, rep.Grade, rep.ImageScanPendingCount)
		}
		if srvID == srv1.ID && rep.ReportVersion == rep1Before.ReportVersion {
			t.Fatalf("expected srv1 ReportVersion to change after writeback")
		}
	}

	// Verify GET /api/health overview reflects updated high grade for srv1 & srv2.
	code, ovBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("overview: %d %s", code, ovBody)
	}
	var ov shared.HealthOverviewResponse
	_ = json.Unmarshal([]byte(ovBody), &ov)
	grades := map[string]string{}
	for _, s := range ov.Servers {
		grades[s.ServerID] = s.Grade
	}
	if grades[srv1.ID] != shared.HealthGradeHigh || grades[srv2.ID] != shared.HealthGradeHigh {
		t.Fatalf("overview grades not updated: %+v", grades)
	}

	// Stale reportVersion ignore request for srv1 MUST return 409 Conflict!
	code, resp := healthAPICall(p, "POST", "/api/servers/"+srv1.ID+"/health/ignores", map[string]any{
		"checkId":       "image.vuln",
		"reason":        "stale modal approval",
		"days":          30,
		"reportVersion": rep1Before.ReportVersion,
		"ignoreVersion": "r0:none",
	})
	if code != 409 {
		t.Fatalf("stale reportVersion ignore after writeback want 409, got %d %s", code, resp)
	}

	// Fresh reportVersion ignore request for image.vuln succeeds (200).
	_, body1After := healthAPICall(p, "GET", "/api/servers/"+srv1.ID+"/health", nil)
	var rep1After shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body1After), &rep1After)
	code, resp = healthAPICall(p, "POST", "/api/servers/"+srv1.ID+"/health/ignores", map[string]any{
		"checkId":       "image.vuln",
		"reason":        "scheduled maintenance upgrade",
		"days":          7,
		"reportVersion": rep1After.ReportVersion,
		"ignoreVersion": "r0:none",
	})
	if code != 200 {
		t.Fatalf("fresh reportVersion ignore for image.vuln want 200, got %d %s", code, resp)
	}

	// srv3 (previous EnrollGeneration) MUST NOT have been written back: its stored image.vuln stays unknown!
	srv3Results, err := p.store.LoadHealthResults(srv3.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range srv3Results {
		if r.ID == "image.vuln" && r.Status != shared.HealthStatusUnknown {
			t.Fatalf("old EnrollGeneration srv3 must not be written back, got status=%s", r.Status)
		}
	}

	// Uploading a 4th server with the SAME image hits the 24h cache immediately with zero extra scans!
	srv4 := seedHealthServerAndUpload(t, p, "srv-wb-4", "tok-wb-4", facts, now.Add(5*time.Minute), "51000000000000000000000000000004")
	p.app.ProcessImageScanQueue(context.Background())
	p.app.imageScanWG.Wait()
	if got := atomic.LoadInt32(&scanCount); got != 1 {
		t.Fatalf("cache hit on srv4 should keep scanCount=1, got %d", got)
	}
	_, body4 := healthAPICall(p, "GET", "/api/servers/"+srv4.ID+"/health", nil)
	var rep4 shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body4), &rep4)
	if rep4.Grade != shared.HealthGradeHigh || rep4.ImageScanPendingCount != 0 {
		t.Fatalf("srv4 cache hit should immediately produce high grade & pending=0, got grade=%s pending=%d", rep4.Grade, rep4.ImageScanPendingCount)
	}
}

func TestHealthSettingsDockerHubCredsEncryptionAuditAndHostScoping(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }
	p.app.trivyURL = "http://mui-trivy:4954"
	secretToken := "dckr_pat_SuperSecretReadOnlyToken98765"

	// 1. Save Docker Hub credentials via PUT /api/settings/health.
	code, body := healthAPICall(p, "PUT", "/api/settings/health", map[string]any{
		"dockerHubUsername": "ops-readonly",
		"dockerHubPassword": secretToken,
	})
	if code != 200 {
		t.Fatalf("PUT settings creds: %d %s", code, body)
	}
	if strings.Contains(body, secretToken) {
		t.Fatalf("PUT response leaked Docker Hub password: %s", body)
	}

	// 2. GET returns configured=true + username, NEVER password.
	code, getBody := healthAPICall(p, "GET", "/api/settings/health", nil)
	if code != 200 {
		t.Fatalf("GET settings: %d %s", code, getBody)
	}
	if strings.Contains(getBody, secretToken) {
		t.Fatalf("GET response leaked Docker Hub password: %s", getBody)
	}
	var resp shared.HealthSettingsResponse
	_ = json.Unmarshal([]byte(getBody), &resp)
	if resp.DockerHub == nil || !resp.DockerHub.Configured || resp.DockerHub.Username != "ops-readonly" {
		t.Fatalf("unexpected dockerHub status: %+v", resp.DockerHub)
	}
	if resp.Trivy == nil || !resp.Trivy.Configured {
		t.Fatalf("unexpected trivy status: %+v", resp.Trivy)
	}

	// 3. Stored DB row is encrypted (does not contain plaintext secret) and audit log contains no secret.
	var rawDBVal string
	if err := p.store.DB.QueryRow(`SELECT value FROM mui_settings WHERE key=$1`, healthDockerHubCredsKey).Scan(&rawDBVal); err != nil {
		t.Fatalf("query stored creds: %v", err)
	}
	if strings.Contains(rawDBVal, secretToken) {
		t.Fatalf("stored DB value must be encrypted, found plaintext secret")
	}
	rows, err := p.store.DB.Query(`SELECT action, detail FROM mui_audit`)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for rows.Next() {
		var action, detail string
		if err := rows.Scan(&action, &detail); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if strings.Contains(detail, secretToken) {
			rows.Close()
			t.Fatalf("audit log leaked secret: action=%s detail=%s", action, detail)
		}
		if action == "settings.health" && strings.Contains(detail, "dockerHub=updated(user=ops-readonly)") {
			foundAudit = true
		}
	}
	rows.Close()
	if !foundAudit {
		t.Fatalf("expected settings.health audit entry for dockerHub update")
	}

	// 4. Worker passes credentials ONLY for docker.io and NOT for ghcr.io.
	var credsMu sync.Mutex
	seenCreds := map[string][2]string{}
	p.app.imageScanRunner = &stubImageScanRunner{
		scanFn: func(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
			credsMu.Lock()
			seenCreds[req.RegistryHost] = [2]string{req.DockerHubUser, req.DockerHubPass}
			credsMu.Unlock()
			return imageScanRunResponse{Result: shared.HealthImageScanResult{JavaDBSkipped: true}}, nil
		},
	}
	_, _ = p.store.EnqueueImageScan(testDigestA, "linux/amd64", "docker.io/library/nginx@"+testDigestA, now)
	_, _ = p.store.EnqueueImageScan(testDigestB, "linux/amd64", "ghcr.io/org/app@"+testDigestB, now)
	p.app.ProcessImageScanQueue(context.Background())
	p.app.imageScanWG.Wait()

	if seenCreds["docker.io"] != [2]string{"ops-readonly", secretToken} {
		t.Fatalf("docker.io should receive decrypted creds, got %+v", seenCreds["docker.io"])
	}
	if seenCreds["ghcr.io"] != [2]string{"", ""} {
		t.Fatalf("ghcr.io must NOT receive Docker Hub creds, got %+v", seenCreds["ghcr.io"])
	}

	// 5. Clear credentials via clearDockerHub=true.
	code, clearBody := healthAPICall(p, "PUT", "/api/settings/health", map[string]any{
		"clearDockerHub": true,
	})
	if code != 200 {
		t.Fatalf("clear dockerhub: %d %s", code, clearBody)
	}
	var clearResp shared.HealthSettingsResponse
	_ = json.Unmarshal([]byte(clearBody), &clearResp)
	if clearResp.DockerHub == nil || clearResp.DockerHub.Configured || clearResp.DockerHub.Username != "" {
		t.Fatalf("expected cleared dockerHub status, got %+v", clearResp.DockerHub)
	}
}

func TestContainerPubliclyExposed_HostNetworkAndBridge(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	// Use a deterministic version snapshot where PostgreSQL 16 is active and latest is 16.9,
	// so postgres:16.4 reliably triggers app.patch_behind without depending on current date.
	vSnap := buildVersionDataSnapshot(nil, builtinVersionDataFile{
		GeneratedAt: "2026-12-01",
		Products: map[string]productVersionData{
			"postgresql": {
				Product: "postgresql",
				Cycles: []versionCycle{
					{Cycle: "16", Latest: "16.9", EOLDate: "2028-11-09"},
				},
			},
		},
	})

	baseEvalCtx := healthEvalContext{
		Now:              now,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		VersionData:      vSnap,
		ImageScans: map[imageScanKey]storedImageScan{
			{Digest: testDigestA, Platform: "linux/amd64"}: {
				Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, Total: 1, JavaDBSkipped: true},
			},
		},
	}

	makeHostContainer := func(networkMode string) shared.HealthDockerContainer {
		return shared.HealthDockerContainer{
			ID:          "abcdef1234567890",
			Name:        "pg",
			Image:       "postgres:16.4",
			RepoDigests: []string{"postgres@" + testDigestA},
			ImageOS:     "linux",
			ImageArch:   "amd64",
			NetworkMode: networkMode,
		}
	}

	// 1. host network container + container-owned 0.0.0.0 / :: listener -> exposed!
	//    image.vuln -> high, app.patch_behind -> medium, host-network note present, NO Docker-UFW-bypass note.
	for _, addr := range []string{"0.0.0.0", "::"} {
		t.Run("host_network_nonloopback_"+addr, func(t *testing.T) {
			c := makeHostContainer("host")
			facts := shared.HealthFacts{
				Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
				Exposure: &shared.HealthExposureFacts{
					ListenersChecked: true,
					Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: addr, Port: 5432, Process: "postgres", PID: 100}},
				},
				Apps: &shared.HealthAppsFacts{
					ListenersChecked: true,
					Listeners:        []shared.HealthListenerProcess{{Process: "postgres", Ports: []int{5432}, Owner: shared.ListenerOwnerContainer}},
				},
			}
			if !containerPubliclyExposed(c, facts, shared.Server{}) {
				t.Fatalf("expected host-network container with %s listener to be exposed", addr)
			}
			iv := evalImageVuln(facts, baseEvalCtx)
			if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
				t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
			}
			if !strings.Contains(iv.Actual, "宿主机网络容器") || !strings.Contains(iv.Actual, "5432") || strings.Contains(iv.Actual, "绕过 UFW") {
				t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
			}
			pb := evalAppPatchBehind(facts, baseEvalCtx)
			if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
				t.Fatalf("app.patch_behind want fail/medium, got %s/%s", pb.Status, pb.Severity)
			}
			if !strings.Contains(pb.Actual, "宿主机网络容器") || !strings.Contains(pb.Actual, "5432") || strings.Contains(pb.Actual, "绕过 UFW") {
				t.Fatalf("app.patch_behind unexpected Actual: %q", pb.Actual)
			}
		})
	}

	// 2. host network container listening ONLY on 127.0.0.1 -> NOT exposed!
	//    (covers both real-Agent case where non-loopback Apps.Listeners has no container listener,
	//     and synthetic case where Exposure.Listeners lists 127.0.0.1).
	t.Run("host_network_loopback_only", func(t *testing.T) {
		c := makeHostContainer("host")
		for _, tc := range []struct {
			name  string
			facts shared.HealthFacts
		}{
			{
				name: "no_nonloopback_container_listeners",
				facts: shared.HealthFacts{
					Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
					Exposure: &shared.HealthExposureFacts{ListenersChecked: true, Listeners: []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd"}}},
					Apps:     &shared.HealthAppsFacts{ListenersChecked: true, Listeners: []shared.HealthListenerProcess{{Process: "sshd", Ports: []int{22}, Owner: shared.ListenerOwnerPackage}}},
				},
			},
			{
				name: "explicit_loopback_listener_only",
				facts: shared.HealthFacts{
					Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
					Exposure: &shared.HealthExposureFacts{ListenersChecked: true, Listeners: []shared.IDSListenPort{{Proto: "tcp", Address: "127.0.0.1", Port: 5432, Process: "postgres"}}},
					Apps:     &shared.HealthAppsFacts{ListenersChecked: true, Listeners: []shared.HealthListenerProcess{{Process: "postgres", Ports: []int{5432}, Owner: shared.ListenerOwnerContainer}}},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if containerPubliclyExposed(c, tc.facts, shared.Server{}) {
					t.Fatalf("expected loopback-only host-network container NOT exposed")
				}
				iv := evalImageVuln(tc.facts, baseEvalCtx)
				if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
					t.Fatalf("image.vuln want fail/medium, got %s/%s", iv.Status, iv.Severity)
				}
				pb := evalAppPatchBehind(tc.facts, baseEvalCtx)
				if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityLow {
					t.Fatalf("app.patch_behind want fail/low, got %s/%s", pb.Status, pb.Severity)
				}
			})
		}
	})

	// 3. Listener collection truncated (or failed) -> host-network container conservatively exposed!
	t.Run("host_network_listeners_truncated", func(t *testing.T) {
		c := makeHostContainer("host")
		facts := shared.HealthFacts{
			Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
			Exposure: &shared.HealthExposureFacts{ListenersChecked: true, ListenersTruncated: true},
			Apps:     &shared.HealthAppsFacts{ListenersChecked: true},
		}
		if !containerPubliclyExposed(c, facts, shared.Server{}) {
			t.Fatalf("expected truncated listeners to conservatively mark host-network container exposed")
		}
		iv := evalImageVuln(facts, baseEvalCtx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln truncated want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "截断") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln truncated unexpected Actual: %q", iv.Actual)
		}
		pb := evalAppPatchBehind(facts, baseEvalCtx)
		if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
			t.Fatalf("app.patch_behind truncated want fail/medium, got %s/%s", pb.Status, pb.Severity)
		}
		if !strings.Contains(pb.Actual, "截断") || strings.Contains(pb.Actual, "绕过 UFW") {
			t.Fatalf("app.patch_behind truncated unexpected Actual: %q", pb.Actual)
		}
	})

	// 4. bridge mode without published ports -> NOT exposed even if another container listens on 0.0.0.0!
	t.Run("bridge_without_published_ports", func(t *testing.T) {
		c := makeHostContainer("bridge")
		facts := shared.HealthFacts{
			Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
			Exposure: &shared.HealthExposureFacts{
				ListenersChecked: true,
				Listeners:        []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres"}},
			},
			Apps: &shared.HealthAppsFacts{
				ListenersChecked: true,
				Listeners:        []shared.HealthListenerProcess{{Process: "postgres", Ports: []int{5432}, Owner: shared.ListenerOwnerContainer}},
			},
		}
		if containerPubliclyExposed(c, facts, shared.Server{}) {
			t.Fatalf("bridge container without published ports must NOT be exposed")
		}
		iv := evalImageVuln(facts, baseEvalCtx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
			t.Fatalf("image.vuln bridge want fail/medium, got %s/%s", iv.Status, iv.Severity)
		}
		pb := evalAppPatchBehind(facts, baseEvalCtx)
		if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityLow {
			t.Fatalf("app.patch_behind bridge want fail/low, got %s/%s", pb.Status, pb.Severity)
		}
	})
}

func TestHostNetworkContainerExposure_UFWReachability(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	vSnap := buildVersionDataSnapshot(nil, builtinVersionDataFile{
		GeneratedAt: "2026-12-01",
		Products: map[string]productVersionData{
			"nginx": {
				Product: "nginx",
				Cycles: []versionCycle{
					{Cycle: "1.26", Latest: "1.26.9", EOLDate: "2028-04-23"},
				},
			},
		},
	})

	hostContainer := shared.HealthDockerContainer{
		ID:          "abcdef1234567890",
		Name:        "edge",
		Image:       "nginx:1.26.2",
		RepoDigests: []string{"nginx@" + testDigestA},
		ImageOS:     "linux",
		ImageArch:   "amd64",
		NetworkMode: "host",
	}

	makeEvalCtx := func(server shared.Server) healthEvalContext {
		return healthEvalContext{
			Server:           server,
			Now:              now,
			TrivyConfigured:  true,
			ImageScanEnabled: true,
			VersionData:      vSnap,
			ImageScans: map[imageScanKey]storedImageScan{
				{Digest: testDigestA, Platform: "linux/amd64"}: {
					Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
					Result: &shared.HealthImageScanResult{CriticalFixable: 1, Total: 1, JavaDBSkipped: true},
				},
			},
		}
	}

	makeHostFacts := func(lp shared.IDSListenPort, exp *shared.HealthExposureFacts, errs map[string]string) shared.HealthFacts {
		expCopy := *exp
		expCopy.ListenersChecked = true
		expCopy.Listeners = []shared.IDSListenPort{lp}
		return shared.HealthFacts{
			Errors: errs,
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{hostContainer},
			},
			Exposure: &expCopy,
			Apps: &shared.HealthAppsFacts{
				ListenersChecked: true,
				Listeners: []shared.HealthListenerProcess{
					{Process: "nginx", Ports: []int{lp.Port}, Owner: shared.ListenerOwnerContainer},
				},
			},
		}
	}

	// 1. Host-network container on 0.0.0.0:8080, UFW active + default deny + no allow for 8080
	//    -> NOT exposed; image.vuln=medium, app.patch_behind=low, Actual contains "均被 UFW 拒绝".
	t.Run("ufw_active_default_deny_blocks_8080", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				UFWRules: []shared.HealthUFWRule{
					{RuleNumber: 1, To: "22/tcp", PortFrom: 22, PortTo: 22, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere"},
				},
			},
			nil,
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if exp.Exposed {
			t.Fatalf("expected host container blocked by UFW to NOT be exposed, got %+v", exp)
		}
		if !strings.Contains(exp.Note, "均被 UFW 拒绝") {
			t.Fatalf("expected UFW-denied note, got %q", exp.Note)
		}
		ctx := makeEvalCtx(srv)
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
			t.Fatalf("image.vuln want fail/medium, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "均被 UFW 拒绝") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
		pb := evalAppPatchBehind(facts, ctx)
		if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityLow {
			t.Fatalf("app.patch_behind want fail/low, got %s/%s", pb.Status, pb.Severity)
		}
		if !strings.Contains(pb.Actual, "均被 UFW 拒绝") || strings.Contains(pb.Actual, "绕过 UFW") {
			t.Fatalf("app.patch_behind unexpected Actual: %q", pb.Actual)
		}
	})

	// 2. Same setup + 8080/tcp ALLOW IN Anywhere -> exposed; image.vuln=high, app.patch_behind=medium.
	t.Run("ufw_active_allows_8080_anywhere", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				UFWRules: []shared.HealthUFWRule{
					{RuleNumber: 1, To: "8080/tcp", PortFrom: 8080, PortTo: 8080, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere"},
				},
			},
			nil,
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if !exp.Exposed {
			t.Fatalf("expected UFW-allowed host container to be exposed, got %+v", exp)
		}
		if exp.Note != "宿主机网络容器，UFW 允许任意来源访问端口 8080" {
			t.Fatalf("unexpected note: %q", exp.Note)
		}
		ctx := makeEvalCtx(srv)
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "UFW 允许任意来源访问端口 8080") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
		pb := evalAppPatchBehind(facts, ctx)
		if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
			t.Fatalf("app.patch_behind want fail/medium, got %s/%s", pb.Status, pb.Severity)
		}
		if !strings.Contains(pb.Actual, "UFW 允许任意来源访问端口 8080") || strings.Contains(pb.Actual, "绕过 UFW") {
			t.Fatalf("app.patch_behind unexpected Actual: %q", pb.Actual)
		}
	})

	// 3. UFW inactive + auto firewall mode -> exposed; image.vuln=high, app.patch_behind=medium.
	t.Run("ufw_inactive_auto_firewall", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled: true,
				UFWStatus:    "inactive",
			},
			nil,
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if !exp.Exposed {
			t.Fatalf("expected inactive UFW in auto mode to mark host container exposed, got %+v", exp)
		}
		ctx := makeEvalCtx(srv)
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if pb := evalAppPatchBehind(facts, ctx); pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
			t.Fatalf("app.patch_behind want fail/medium, got %s/%s", pb.Status, pb.Severity)
		}
	})

	// 4. UFW inactive + manual firewall mode -> uncertain, conservatively exposed; Note contains "无法确认".
	t.Run("ufw_inactive_manual_firewall", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "manual"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled: false,
				UFWStatus:    "inactive",
			},
			nil,
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if !exp.Exposed {
			t.Fatalf("expected manual firewall with inactive UFW to conservatively mark host container exposed, got %+v", exp)
		}
		if !strings.Contains(exp.Note, "无法确认") {
			t.Fatalf("expected uncertain note containing 无法确认, got %q", exp.Note)
		}
		ctx := makeEvalCtx(srv)
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "无法确认") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
		pb := evalAppPatchBehind(facts, ctx)
		if pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
			t.Fatalf("app.patch_behind want fail/medium, got %s/%s", pb.Status, pb.Severity)
		}
		if !strings.Contains(pb.Actual, "无法确认") || strings.Contains(pb.Actual, "绕过 UFW") {
			t.Fatalf("app.patch_behind unexpected Actual: %q", pb.Actual)
		}
	})

	// 5. facts.Errors["ufw"] non-empty -> conservatively exposed; Note contains "无法确认".
	t.Run("ufw_collection_error", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
			},
			map[string]string{"ufw": "ufw status permission denied"},
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if !exp.Exposed || !strings.Contains(exp.Note, "无法确认") {
			t.Fatalf("expected UFW error to conservatively expose with 无法确认 note, got %+v", exp)
		}
		ctx := makeEvalCtx(srv)
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "无法确认") {
			t.Fatalf("image.vuln want fail/high with 无法确认, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
		if pb := evalAppPatchBehind(facts, ctx); pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium || !strings.Contains(pb.Actual, "无法确认") {
			t.Fatalf("app.patch_behind want fail/medium with 无法确认, got %s/%s actual=%q", pb.Status, pb.Severity, pb.Actual)
		}
	})

	// 6. UFW rules truncated and candidate port did not match any rule -> conservatively exposed.
	t.Run("ufw_rules_truncated_unmatched_port", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		facts := makeHostFacts(
			shared.IDSListenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "nginx", PID: 101},
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				UFWRulesTruncated:  true,
				UFWRules: []shared.HealthUFWRule{
					{RuleNumber: 1, To: "22/tcp", PortFrom: 22, PortTo: 22, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere"},
				},
			},
			nil,
		)
		exp := evaluateContainerExposure(hostContainer, facts, srv)
		if !exp.Exposed || !strings.Contains(exp.Note, "无法确认") {
			t.Fatalf("expected truncated UFW rules to conservatively expose with 无法确认 note, got %+v", exp)
		}
		ctx := makeEvalCtx(srv)
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "无法确认") {
			t.Fatalf("image.vuln want fail/high with 无法确认, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
		if pb := evalAppPatchBehind(facts, ctx); pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium || !strings.Contains(pb.Actual, "无法确认") {
			t.Fatalf("app.patch_behind want fail/medium with 无法确认, got %s/%s actual=%q", pb.Status, pb.Severity, pb.Actual)
		}
	})

	// 7. IPv6 listener [::]:8080 with IPv4-only allow rule -> matches ufwAnalyzeAnySource
	//    address-family rules and agrees exactly with evalNetRiskyService on the same listener.
	t.Run("ipv6_listener_with_ipv4_only_allow_rule_matches_risky_service", func(t *testing.T) {
		srv := shared.Server{FirewallMode: "ufw"}
		v6Listener := shared.IDSListenPort{Proto: "tcp6", Address: "::", Port: 8080, Process: "nginx", PID: 101}
		factsV4RuleOnly := makeHostFacts(
			v6Listener,
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				UFWRules: []shared.HealthUFWRule{
					{RuleNumber: 1, To: "8080/tcp", PortFrom: 8080, PortTo: 8080, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere", V6: false},
				},
			},
			nil,
		)

		// Compare with net.risky_service on the exact same listener and UFW ruleset.
		riskyCtx := healthEvalContext{
			Server: srv,
			RiskyServicePorts: map[int]riskyServiceSpec{
				8080: {Name: "HTTP-Alt", Severity: shared.HealthSeverityHigh},
			},
		}
		riskyRes := evalNetRiskyService(factsV4RuleOnly, riskyCtx)
		riskyExposed := riskyRes.Status == shared.HealthStatusFail
		exp := evaluateContainerExposure(hostContainer, factsV4RuleOnly, srv)
		if exp.Exposed != riskyExposed {
			t.Fatalf("exposure mismatch with net.risky_service: container.Exposed=%v, risky.Status=%s", exp.Exposed, riskyRes.Status)
		}
		if exp.Exposed {
			t.Fatalf("expected [::]:8080 with IPv4-only allow rule to NOT be exposed, got %+v", exp)
		}
		if !strings.Contains(exp.Note, "均被 UFW 拒绝") {
			t.Fatalf("expected UFW-denied note for [::]:8080, got %q", exp.Note)
		}
		ctx := makeEvalCtx(srv)
		if iv := evalImageVuln(factsV4RuleOnly, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium || !strings.Contains(iv.Actual, "均被 UFW 拒绝") {
			t.Fatalf("image.vuln want fail/medium with 均被 UFW 拒绝, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
		if pb := evalAppPatchBehind(factsV4RuleOnly, ctx); pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityLow || !strings.Contains(pb.Actual, "均被 UFW 拒绝") {
			t.Fatalf("app.patch_behind want fail/low with 均被 UFW 拒绝, got %s/%s actual=%q", pb.Status, pb.Severity, pb.Actual)
		}

		// Control case: adding IPv6 allow rule exposes BOTH net.risky_service and host-network container.
		factsV6Rule := makeHostFacts(
			v6Listener,
			&shared.HealthExposureFacts{
				UFWInstalled:       true,
				UFWStatus:          "active",
				UFWDefaultIncoming: "deny",
				UFWRules: []shared.HealthUFWRule{
					{RuleNumber: 1, To: "8080/tcp (v6)", PortFrom: 8080, PortTo: 8080, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere (v6)", V6: true},
				},
			},
			nil,
		)
		riskyV6 := evalNetRiskyService(factsV6Rule, riskyCtx)
		expV6 := evaluateContainerExposure(hostContainer, factsV6Rule, srv)
		if expV6.Exposed != (riskyV6.Status == shared.HealthStatusFail) || !expV6.Exposed {
			t.Fatalf("control v6 allow mismatch: container=%+v, risky=%s", expV6, riskyV6.Status)
		}
		if iv := evalImageVuln(factsV6Rule, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln v6 control want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if pb := evalAppPatchBehind(factsV6Rule, ctx); pb.Status != shared.HealthStatusFail || pb.Severity != shared.HealthSeverityMedium {
			t.Fatalf("app.patch_behind v6 control want fail/medium, got %s/%s", pb.Status, pb.Severity)
		}
	})
}

func TestImageScanRescanRetainsPrevResultAndClearsOnCompletion(t *testing.T) {
	p := newTestMui(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	c := testDockerContainer("web", "ghcr.io/acme/web:2.0.0", testDigestA, true)
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
	}

	// 1. Seed a completed scan at t0 with 1 fixable critical vulnerability.
	if _, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "ghcr.io/acme/web@"+testDigestA, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ClaimNextImageScan(t0, 2); err != nil {
		t.Fatal(err)
	}
	oldRes := &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 2, Total: 3, JavaDBSkipped: true}
	if ok, err := p.store.CompleteImageScan(testDigestA, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", t0.Add(-time.Hour), oldRes, t0); err != nil || !ok {
		t.Fatalf("complete initial scan: ok=%v err=%v", ok, err)
	}

	// 2. After 25h (< 7d), re-enqueue copies result/finished_at/db/ver to prev_* and switches to queued.
	tRescan := t0.Add(25 * time.Hour)
	enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "ghcr.io/acme/web@"+testDigestA, tRescan)
	if err != nil || !enq {
		t.Fatalf("re-enqueue expired done: enq=%v err=%v", enq, err)
	}
	row, err := p.store.LoadImageScan(testDigestA, "linux/amd64")
	if err != nil || row == nil || row.Status != shared.ImageScanStatusQueued || row.PrevResult == nil || row.PrevResult.CriticalFixable != 1 || !row.PrevFinishedAt.Equal(t0) {
		t.Fatalf("expected queued with snapshotted prev_*, got %+v err=%v", row, err)
	}

	// While queued (< 7d): uses previous result, NOT pending, image.vuln stays fail/high, view flags Rescanning=true.
	evalCtx := healthEvalContext{
		Now:              tRescan,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		ImageScans:       map[imageScanKey]storedImageScan{{Digest: testDigestA, Platform: "linux/amd64"}: *row},
	}
	items, pending := resolveServerImageContainerScans(facts, evalCtx)
	if pending != 0 || len(items) != 1 || items[0].View.Status != shared.ImageScanStatusDone || !items[0].View.Rescanning || items[0].View.PreviousFinishedAt == nil || !items[0].View.PreviousFinishedAt.Equal(t0) {
		t.Fatalf("queued rescan <7d should retain old result: pending=%d items=%+v", pending, items)
	}
	iv := evalImageVuln(facts, evalCtx)
	if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "正在重新扫描") {
		t.Fatalf("image.vuln during rescan <7d want fail/high with rescanning note, got %+v", iv)
	}

	// Claim -> running: still retains old result while < 7d.
	if _, err := p.store.ClaimNextImageScan(tRescan.Add(time.Minute), 2); err != nil {
		t.Fatal(err)
	}
	rowRun, _ := p.store.LoadImageScan(testDigestA, "linux/amd64")
	evalCtx.ImageScans[imageScanKey{Digest: testDigestA, Platform: "linux/amd64"}] = *rowRun
	itemsRun, pendingRun := resolveServerImageContainerScans(facts, evalCtx)
	if pendingRun != 0 || itemsRun[0].View.Status != shared.ImageScanStatusDone || !itemsRun[0].View.Rescanning {
		t.Fatalf("running rescan <7d should retain old result: pending=%d view=%+v", pendingRun, itemsRun[0].View)
	}

	// 3. If prev_finished_at is older than 7 days, do NOT use old result -> show pending/scanning.
	evalCtxOld := evalCtx
	evalCtxOld.Now = t0.Add(7*24*time.Hour + time.Minute)
	itemsOld, pendingOld := resolveServerImageContainerScans(facts, evalCtxOld)
	if pendingOld != 1 || itemsOld[0].View.Status != shared.ImageScanStatusRunning || itemsOld[0].View.Rescanning {
		t.Fatalf("rescan >7d old prev must fall back to pending: pending=%d view=%+v", pendingOld, itemsOld[0].View)
	}
	ivOld := evalImageVuln(facts, evalCtxOld)
	if ivOld.Status != shared.HealthStatusUnknown || !ivOld.ImageScanPending {
		t.Fatalf("image.vuln with >7d prev want unknown+pending, got %+v", ivOld)
	}

	// 4. Complete rescan as done -> prev_* cleared, new clean result used.
	tDone := tRescan.Add(2 * time.Minute)
	newRes := &shared.HealthImageScanResult{CriticalFixable: 0, HighFixable: 0, Medium: 1, Total: 1, JavaDBSkipped: true}
	if ok, err := p.store.CompleteImageScan(testDigestA, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", tDone, newRes, tDone); err != nil || !ok {
		t.Fatalf("complete rescan done: ok=%v err=%v", ok, err)
	}
	rowDone, _ := p.store.LoadImageScan(testDigestA, "linux/amd64")
	if rowDone.PrevResult != nil || !rowDone.PrevFinishedAt.IsZero() || rowDone.Result == nil || rowDone.Result.CriticalFixable != 0 {
		t.Fatalf("done completion must clear prev_* and store new result: %+v", rowDone)
	}

	// 5. Re-enqueue after 25h again, claim, then fail -> prev_* cleared, status shows failed (no fallback).
	tRescan2 := tDone.Add(25 * time.Hour)
	if enq, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "ghcr.io/acme/web@"+testDigestA, tRescan2); err != nil || !enq {
		t.Fatalf("second re-enqueue: enq=%v err=%v", enq, err)
	}
	if _, err := p.store.ClaimNextImageScan(tRescan2, 2); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.store.CompleteImageScan(testDigestA, "linux/amd64", shared.ImageScanStatusFailed, "registry error", "0.77.0", tRescan2, nil, tRescan2.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("complete rescan failed: ok=%v err=%v", ok, err)
	}
	rowFail, _ := p.store.LoadImageScan(testDigestA, "linux/amd64")
	if rowFail.Status != shared.ImageScanStatusFailed || rowFail.PrevResult != nil || !rowFail.PrevFinishedAt.IsZero() {
		t.Fatalf("failed completion must clear prev_* and report failed: %+v", rowFail)
	}
	evalCtxFail := healthEvalContext{
		Now:              tRescan2.Add(2 * time.Minute),
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		ImageScans:       map[imageScanKey]storedImageScan{{Digest: testDigestA, Platform: "linux/amd64"}: *rowFail},
	}
	itemsFail, pendingFail := resolveServerImageContainerScans(facts, evalCtxFail)
	if pendingFail != 0 || itemsFail[0].View.Status != shared.ImageScanStatusFailed || itemsFail[0].View.Rescanning {
		t.Fatalf("failed rescan must show failed without falling back: pending=%d view=%+v", pendingFail, itemsFail[0].View)
	}
}

func TestImageScanMissingRecordPendingVsNotQueuedAndLateTrivyEnable(t *testing.T) {
	now := time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)
	c := testDockerContainer("web", "ghcr.io/acme/web:2.0.0", testDigestA, false)
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{c}},
	}

	// 1. Main upload flow (MissingScanIsPending=true): missing row -> queued/pending, excluded from 1/3 incomplete.
	ctxMain := healthEvalContext{
		Now:                  now,
		TrivyConfigured:      true,
		ImageScanEnabled:     true,
		MissingScanIsPending: true,
	}
	itemsMain, pendingMain := resolveServerImageContainerScans(facts, ctxMain)
	if pendingMain != 1 || itemsMain[0].View.Status != shared.ImageScanStatusQueued {
		t.Fatalf("main path missing row want pending=1 queued, got pending=%d status=%s", pendingMain, itemsMain[0].View.Status)
	}
	ivMain := evalImageVuln(facts, ctxMain)
	if ivMain.Status != shared.HealthStatusUnknown || !ivMain.ImageScanPending {
		t.Fatalf("main path missing row want unknown+pending, got %+v", ivMain)
	}
	if grade, _, _ := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "patch.security", Status: shared.HealthStatusPass, Severity: shared.HealthSeverityHigh},
		ivMain,
	}); grade != shared.HealthGradeGood {
		t.Fatalf("main path pending unknown must NOT trigger incomplete grade, got %s", grade)
	}

	// 2. Non-upload path (MissingScanIsPending=false): missing row -> notQueued, pending=0,
	//    image.vuln=unknown ("部分镜像尚未扫描") AND counts toward 1/3 incomplete rule!
	ctxRead := healthEvalContext{
		Now:                  now,
		TrivyConfigured:      true,
		ImageScanEnabled:     true,
		MissingScanIsPending: false,
	}
	itemsRead, pendingRead := resolveServerImageContainerScans(facts, ctxRead)
	if pendingRead != 0 || itemsRead[0].View.Status != shared.ImageScanStatusNotQueued || itemsRead[0].View.Error != imageScanNotQueuedReason {
		t.Fatalf("non-upload missing row want pending=0 notQueued, got pending=%d view=%+v", pendingRead, itemsRead[0].View)
	}
	ivRead := evalImageVuln(facts, ctxRead)
	if ivRead.Status != shared.HealthStatusUnknown || ivRead.ImageScanPending || ivRead.Summary != "部分镜像尚未扫描" {
		t.Fatalf("non-upload missing row want unknown/non-pending/'部分镜像尚未扫描', got %+v", ivRead)
	}
	if grade, _, _ := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "patch.security", Status: shared.HealthStatusPass, Severity: shared.HealthSeverityHigh},
		ivRead,
	}); grade != shared.HealthGradeIncomplete {
		t.Fatalf("notQueued unknown MUST count toward 1/3 incomplete rule (1/2 -> incomplete), got %s", grade)
	}

	// 3. Report evaluated when Trivy was NOT configured, then Trivy gets configured later:
	//    GET /api/servers/{id}/health must show notQueued and ImageScanPendingCount==0 (never "扫描中").
	p := newTestMui(t)
	p.app.healthNow = func() time.Time { return now }
	p.app.trivyURL = "" // Initially unconfigured.

	uploadFacts := cleanPhaseCFacts(now)
	uploadFacts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Containers:    []shared.HealthDockerContainer{c},
	}
	srv := seedHealthServerAndUpload(t, p, "srv-late-trivy", "tok-late-trivy", uploadFacts, now, "52000000000000000000000000000001")

	// Enable Trivy later without a new scan yet.
	p.app.trivyURL = "http://mui-trivy:4954"
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("GET health after late trivy enable: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)
	if rep.ImageScanPendingCount != 0 {
		t.Fatalf("late-enabled trivy report must not be pending, got ImageScanPendingCount=%d", rep.ImageScanPendingCount)
	}
	if len(rep.ImageScans) != 1 || rep.ImageScans[0].Status != shared.ImageScanStatusNotQueued || rep.ImageScans[0].Error != imageScanNotQueuedReason {
		t.Fatalf("late-enabled trivy report expected notQueued scan view, got %+v", rep.ImageScans)
	}
}

func testDigestHex(i int) string {
	return fmt.Sprintf("sha256:%064x", i+1)
}

func TestEvalImageVuln_StructuredRowsScreenshotAndActualSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	boolFalse := false
	boolTrue := true

	// Build 10 vulnerable containers (qbit placed last to prove exposure sorting puts it first)
	// plus 3 clean containers with zero fixable critical/high vulnerabilities.
	containers := make([]shared.HealthDockerContainer, 0, 13)
	scans := make(map[imageScanKey]storedImageScan, 13)

	// 9 internal (loopback-only) vulnerable containers.
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("app-%02d", i+1)
		img := fmt.Sprintf("ghcr.io/example/%s:1.%d.0", name, i)
		dig := testDigestHex(100 + i)
		containers = append(containers, testDockerContainer(name, img, dig, false))
		scans[imageScanKey{Digest: dig, Platform: "linux/amd64"}] = storedImageScan{
			Digest: dig, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{
				CriticalFixable: (i % 3) + 1,
				HighFixable:     i + 2,
				CriticalUnfixed: i % 2,
				HighUnfixed:     1,
				Medium:          5 + i,
				Low:             2 + i,
				Total:           20,
				JavaDBSkipped:   true,
			},
		}
	}
	// 3 clean containers (only unfixed/medium/low).
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("clean-%02d", i+1)
		img := fmt.Sprintf("alpine:3.2%d", i)
		dig := testDigestHex(200 + i)
		containers = append(containers, testDockerContainer(name, img, dig, false))
		scans[imageScanKey{Digest: dig, Platform: "linux/amd64"}] = storedImageScan{
			Digest: dig, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{
				CriticalUnfixed: 1,
				HighUnfixed:     2,
				Medium:          3,
				Low:             4,
				Total:           10,
				JavaDBSkipped:   true,
			},
		}
	}
	// qbit: Docker iptables=false + userland-proxy=true + UFW allows 8081/tcp -> proxy + ExposureNote.
	qbitDig := testDigestHex(300)
	qbit := shared.HealthDockerContainer{
		ID:          "cid-qbit",
		Name:        "qbit",
		Image:       "lscr.io/linuxserver/qbittorrent:5.0.3",
		RepoDigests: []string{"lscr.io/linuxserver/qbittorrent@" + qbitDig},
		ImageOS:     "linux",
		ImageArch:   "amd64",
		Ports:       []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 8081, ContainerPort: 8081, Proto: "tcp"}},
	}
	containers = append(containers, qbit)
	scans[imageScanKey{Digest: qbitDig, Platform: "linux/amd64"}] = storedImageScan{
		Digest: qbitDig, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
		Result: &shared.HealthImageScanResult{
			CriticalFixable: 1,
			HighFixable:     0,
			CriticalUnfixed: 2,
			HighUnfixed:     3,
			Medium:          4,
			Low:             5,
			Total:           15,
			JavaDBSkipped:   true,
		},
	}

	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "27.3.1",
			Containers:    containers,
			Firewall: &shared.HealthDockerFirewallFacts{
				Checked:            true,
				DaemonConfigRead:   true,
				IPTables:           &boolFalse,
				UserlandProxy:      &boolTrue,
				NATChecked4:        true,
				DockerUserChecked4: true,
			},
		},
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{
					RuleNumber: 1,
					To:         "8081/tcp",
					Action:     "ALLOW",
					Direction:  "IN",
					From:       "Anywhere",
					PortFrom:   8081,
					PortTo:     8081,
					Protos:     []string{"tcp"},
				},
			},
		},
	}
	ctx := healthEvalContext{
		Now:              now,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		ImageScans:       scans,
		VersionData:      buildVersionDataSnapshot(nil, loadBuiltinVersionData()),
	}

	// Snapshot the exact pre-change Actual string produced by the original formatting logic.
	expectedActual := strings.Join([]string{
		"app-01（ghcr.io/example/app-01:1.0.0）：有修复版本 严重 1 / 高危 2，无修复版本 严重 0 / 高危 1，中危 5 / 低危 2",
		"app-02（ghcr.io/example/app-02:1.1.0）：有修复版本 严重 2 / 高危 3，无修复版本 严重 1 / 高危 1，中危 6 / 低危 3",
		"app-03（ghcr.io/example/app-03:1.2.0）：有修复版本 严重 3 / 高危 4，无修复版本 严重 0 / 高危 1，中危 7 / 低危 4",
		"app-04（ghcr.io/example/app-04:1.3.0）：有修复版本 严重 1 / 高危 5，无修复版本 严重 1 / 高危 1，中危 8 / 低危 5",
		"app-05（ghcr.io/example/app-05:1.4.0）：有修复版本 严重 2 / 高危 6，无修复版本 严重 0 / 高危 1，中危 9 / 低危 6",
		"app-06（ghcr.io/example/app-06:1.5.0）：有修复版本 严重 3 / 高危 7，无修复版本 严重 1 / 高危 1，中危 10 / 低危 7",
		"app-07（ghcr.io/example/app-07:1.6.0）：有修复版本 严重 1 / 高危 8，无修复版本 严重 0 / 高危 1，中危 11 / 低危 8",
		"app-08（ghcr.io/example/app-08:1.7.0）：有修复版本 严重 2 / 高危 9，无修复版本 严重 1 / 高危 1，中危 12 / 低危 9",
		"app-09（ghcr.io/example/app-09:1.8.0）：有修复版本 严重 3 / 高危 10，无修复版本 严重 0 / 高危 1，中危 13 / 低危 10",
		"clean-01（alpine:3.20）：有修复版本 严重 0 / 高危 0，无修复版本 严重 1 / 高危 2，中危 3 / 低危 4",
		"clean-02（alpine:3.21）：有修复版本 严重 0 / 高危 0，无修复版本 严重 1 / 高危 2，中危 3 / 低危 4",
		"clean-03（alpine:3.22）：有修复版本 严重 0 / 高危 0，无修复版本 严重 1 / 高危 2，中危 3 / 低危 4",
		"qbit（lscr.io/linuxserver/qbittorrent:5.0.3，对外发布端口）：有修复版本 严重 1 / 高危 0，无修复版本 严重 2 / 高危 3，中危 4 / 低危 5",
	}, "；") + "。Docker 未直接写 iptables，端口经 docker-proxy 受 UFW 约束；本机 UFW 允许任意来源（可能对外开放：#1 8081/tcp ALLOW IN Anywhere）"

	res := evalImageVuln(facts, ctx)
	if res.Status != shared.HealthStatusFail || res.Severity != shared.HealthSeverityHigh {
		t.Fatalf("want fail/high, got %s/%s", res.Status, res.Severity)
	}
	if res.Actual != expectedActual {
		t.Fatalf("Actual changed unexpectedly:\ngot:  %s\nwant: %s", res.Actual, expectedActual)
	}
	if len(res.ImageVulnRows) != 10 || res.ImageVulnRowsTotal != 10 {
		t.Fatalf("want 10 rows (total 10), got len=%d total=%d", len(res.ImageVulnRows), res.ImageVulnRowsTotal)
	}
	if res.ImageVulnCleanCount != 3 {
		t.Fatalf("want ImageVulnCleanCount=3, got %d", res.ImageVulnCleanCount)
	}
	first := res.ImageVulnRows[0]
	if first.Container != "qbit" || first.Exposure != shared.ImageVulnExposureProxy || first.ExposureNote == "" {
		t.Fatalf("expected qbit first with proxy exposure and note, got %+v", first)
	}
	if first.CriticalFixable != 1 || first.HighFixable != 0 || first.CriticalUnfixable != 2 || first.HighUnfixable != 3 || first.Medium != 4 || first.Low != 5 {
		t.Fatalf("unexpected qbit counts: %+v", first)
	}
	for _, row := range res.ImageVulnRows[1:] {
		if row.Exposure != shared.ImageVulnExposureNone || row.ExposureNote != "" {
			t.Fatalf("non-qbit row must have none exposure and empty note, got %+v", row)
		}
	}
}

func TestEvalImageVuln_RowsSortOrderAndStability(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	items := []evaluatedContainerImage{
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: false, Kind: containerExposureNone}},
			View: shared.HealthImageContainerScan{
				ContainerName: "z-none", Image: "img:1", Exposed: false,
				Result: &shared.HealthImageScanResult{CriticalFixable: 5, HighFixable: 1},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: false, Kind: containerExposureNone}},
			View: shared.HealthImageContainerScan{
				ContainerName: "a-none", Image: "img:1", Exposed: false,
				Result: &shared.HealthImageScanResult{CriticalFixable: 5, HighFixable: 1},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: true, Kind: containerExposureHostNetworkListener, Note: "host note"}},
			View: shared.HealthImageContainerScan{
				ContainerName: "c-host", Image: "img:2", Exposed: true,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 0},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: true, Kind: containerExposurePublishedPortUncertain, Note: "uncertain note"}},
			View: shared.HealthImageContainerScan{
				ContainerName: "c-uncertain", Image: "img:3", Exposed: true,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 0},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: true, Kind: containerExposurePublishedPortProxy, Note: "proxy note"}},
			View: shared.HealthImageContainerScan{
				ContainerName: "c-proxy", Image: "img:4", Exposed: true,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 0},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: true, Kind: containerExposurePublishedPort}},
			View: shared.HealthImageContainerScan{
				ContainerName: "c-pub-low", Image: "img:5", Exposed: true,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 2},
			},
		},
		{
			Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{Exposed: true, Kind: containerExposurePublishedPort}},
			View: shared.HealthImageContainerScan{
				ContainerName: "c-pub-high", Image: "img:6", Exposed: true,
				Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: 9},
			},
		},
	}

	wantOrder := []string{"c-pub-high", "c-pub-low", "c-proxy", "c-uncertain", "c-host", "a-none", "z-none"}
	wantExposures := []string{"published", "published", "proxy", "uncertain", "host", "none", "none"}

	for run := 0; run < 20; run++ {
		perm := make([]evaluatedContainerImage, len(items))
		for i := range items {
			perm[i] = items[(i+run*3)%len(items)]
		}
		var res shared.HealthCheckResult
		populateImageVulnTableFields(&res, perm, len(perm), nil)
		if len(res.ImageVulnRows) != len(wantOrder) {
			t.Fatalf("run %d: got %d rows, want %d", run, len(res.ImageVulnRows), len(wantOrder))
		}
		for i := range wantOrder {
			if res.ImageVulnRows[i].Container != wantOrder[i] || res.ImageVulnRows[i].Exposure != wantExposures[i] {
				t.Fatalf("run %d idx %d: got (%s,%s), want (%s,%s)",
					run, i, res.ImageVulnRows[i].Container, res.ImageVulnRows[i].Exposure, wantOrder[i], wantExposures[i])
			}
		}
	}
	_ = now
}

func TestEvalImageVuln_RowsTruncatedAt64AndSanitized(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	containers := make([]shared.HealthDockerContainer, 0, 77)
	scans := make(map[imageScanKey]storedImageScan, 77)

	for i := 0; i < 75; i++ {
		name := fmt.Sprintf("svc-%03d", i)
		img := fmt.Sprintf("nginx:1.26.%d", i)
		dig := testDigestHex(500 + i)
		containers = append(containers, testDockerContainer(name, img, dig, false))
		scans[imageScanKey{Digest: dig, Platform: "linux/amd64"}] = storedImageScan{
			Digest: dig, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{CriticalFixable: 1, HighFixable: i, Total: i + 1, JavaDBSkipped: true},
		}
	}
	for i := 0; i < 2; i++ {
		dig := testDigestHex(700 + i)
		containers = append(containers, testDockerContainer(fmt.Sprintf("clean-%d", i), "busybox:1.36", dig, false))
		scans[imageScanKey{Digest: dig, Platform: "linux/amd64"}] = storedImageScan{
			Digest: dig, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{Medium: 1, Total: 1, JavaDBSkipped: true},
		}
	}
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: containers},
	}
	ctx := healthEvalContext{
		Now:              now,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		ImageScans:       scans,
	}
	res := evalImageVuln(facts, ctx)
	if len(res.ImageVulnRows) != 64 {
		t.Fatalf("want 64 truncated rows, got %d", len(res.ImageVulnRows))
	}
	if res.ImageVulnRowsTotal != 75 {
		t.Fatalf("want ImageVulnRowsTotal=75, got %d", res.ImageVulnRowsTotal)
	}
	if res.ImageVulnCleanCount != 2 {
		t.Fatalf("want ImageVulnCleanCount=2, got %d", res.ImageVulnCleanCount)
	}
	// Verify highest HighFixable (74) is first.
	if res.ImageVulnRows[0].HighFixable != 74 {
		t.Fatalf("expected highest HighFixable=74 first, got %+v", res.ImageVulnRows[0])
	}
	// Verify field sanitization caps (container <= 128, image <= 256, note <= 300).
	var sanitizedRes shared.HealthCheckResult
	populateImageVulnTableFields(&sanitizedRes, []evaluatedContainerImage{{
		Target: resolvedContainerImageTarget{Exposure: containerExposureInfo{
			Exposed: true, Kind: containerExposurePublishedPortProxy, Note: "\x1b[33m" + strings.Repeat("n", 340),
		}},
		View: shared.HealthImageContainerScan{
			ContainerName: "\x1b[31m" + strings.Repeat("c", 160),
			Image:         strings.Repeat("i", 300),
			Exposed:       true,
			Result:        &shared.HealthImageScanResult{CriticalFixable: 1},
		},
	}}, 1, []string{"\x1b[31m" + strings.Repeat("p", 150)})
	got := sanitizedRes.ImageVulnRows[0]
	if len([]rune(got.Container)) != 128 || strings.Contains(got.Container, "\x1b") {
		t.Fatalf("container not sanitized/truncated to 128: len=%d", len([]rune(got.Container)))
	}
	if len([]rune(got.Image)) != 256 {
		t.Fatalf("image not truncated to 256: len=%d", len([]rune(got.Image)))
	}
	if len([]rune(got.ExposureNote)) != 300 || strings.Contains(got.ExposureNote, "\x1b") {
		t.Fatalf("note not sanitized/truncated to 300: len=%d", len([]rune(got.ExposureNote)))
	}
	if len(sanitizedRes.ImageVulnPending) != 1 || len([]rune(sanitizedRes.ImageVulnPending[0])) != 128 {
		t.Fatalf("pending name not sanitized/truncated to 128: %+v", sanitizedRes.ImageVulnPending)
	}
}

func TestEvalImageVuln_PendingAndUnknownBranches(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cClean := testDockerContainer("clean-app", "alpine:3.20", testDigestA, false)
	cPending1 := testDockerContainer("worker-1", "python:3.12", testDigestB, false)
	cVuln := testDockerContainer("api", "node:20", testDigestHex(900), true)

	// 1. Pure unknown (scanning in progress): clean container + pending container.
	factsUnknown := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cClean, cPending1}},
	}
	ctxUnknown := healthEvalContext{
		Now:              now,
		TrivyConfigured:  true,
		ImageScanEnabled: true,
		ImageScans: map[imageScanKey]storedImageScan{
			{Digest: testDigestA, Platform: "linux/amd64"}: {
				Digest: testDigestA, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
				Result: &shared.HealthImageScanResult{Medium: 1, Total: 1, JavaDBSkipped: true},
			},
			{Digest: testDigestB, Platform: "linux/amd64"}: {
				Digest: testDigestB, Platform: "linux/amd64", Status: shared.ImageScanStatusRunning,
			},
		},
	}
	resUnknown := evalImageVuln(factsUnknown, ctxUnknown)
	if resUnknown.Status != shared.HealthStatusUnknown || !resUnknown.ImageScanPending {
		t.Fatalf("want unknown+ImageScanPending, got %+v", resUnknown)
	}
	if resUnknown.ImageVulnCleanCount != 1 {
		t.Fatalf("want ImageVulnCleanCount=1 in unknown branch, got %d", resUnknown.ImageVulnCleanCount)
	}
	if !slices.Equal(resUnknown.ImageVulnPending, []string{"worker-1"}) {
		t.Fatalf("want ImageVulnPending=[worker-1], got %+v", resUnknown.ImageVulnPending)
	}
	if len(resUnknown.ImageVulnRows) != 0 {
		t.Fatalf("want 0 rows when no vulnerable container completed, got %+v", resUnknown.ImageVulnRows)
	}

	// 2. Partial fail while another image is still scanning: rows, clean count, and pending all populated.
	factsPartial := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cClean, cPending1, cVuln}},
	}
	ctxPartial := ctxUnknown
	ctxPartial.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: testDigestA, Platform: "linux/amd64"}:    ctxUnknown.ImageScans[imageScanKey{Digest: testDigestA, Platform: "linux/amd64"}],
		{Digest: testDigestB, Platform: "linux/amd64"}:    ctxUnknown.ImageScans[imageScanKey{Digest: testDigestB, Platform: "linux/amd64"}],
		{Digest: testDigestHex(900), Platform: "linux/amd64"}: {
			Digest: testDigestHex(900), Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now,
			Result: &shared.HealthImageScanResult{CriticalFixable: 2, HighFixable: 3, Total: 5, JavaDBSkipped: true},
		},
	}
	resPartial := evalImageVuln(factsPartial, ctxPartial)
	if resPartial.Status != shared.HealthStatusFail || len(resPartial.ImageVulnRows) != 1 || resPartial.ImageVulnRowsTotal != 1 {
		t.Fatalf("want fail with 1 row, got status=%s len=%d total=%d", resPartial.Status, len(resPartial.ImageVulnRows), resPartial.ImageVulnRowsTotal)
	}
	if resPartial.ImageVulnRows[0].Container != "api" || resPartial.ImageVulnCleanCount != 1 || !slices.Equal(resPartial.ImageVulnPending, []string{"worker-1"}) {
		t.Fatalf("unexpected partial fail table metadata: %+v", resPartial)
	}
}

func TestImageScanWriteback_PersistsImageVulnRows(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 12, 16, 30, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }
	p.app.trivyURL = "http://mui-trivy:4954"

	cPub := testDockerContainer("web", "nginx:1.26.2", testDigestA, true)
	cClean := testDockerContainer("sidecar", "alpine:3.20", testDigestB, false)
	facts := cleanPhaseCFacts(now)
	facts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "27.3.1",
		Containers:    []shared.HealthDockerContainer{cPub, cClean},
	}

	// Upload initial report (scans queued/running).
	srv := seedHealthServerAndUpload(t, p, "srv-writeback-rows", "tok-wb-rows", facts, now, "53000000000000000000000000000001")

	// Complete both image scans in store and invoke writeback.
	if _, err := p.store.EnqueueImageScan(testDigestA, "linux/amd64", "nginx@"+testDigestA, now); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ClaimNextImageScan(now, 2); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.store.CompleteImageScan(testDigestA, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", now,
		&shared.HealthImageScanResult{CriticalFixable: 2, HighFixable: 4, CriticalUnfixed: 1, HighUnfixed: 3, Medium: 5, Low: 6, Total: 21, JavaDBSkipped: true}, now); err != nil || !ok {
		t.Fatalf("complete digestA: ok=%v err=%v", ok, err)
	}
	if _, err := p.store.EnqueueImageScan(testDigestB, "linux/amd64", "alpine@"+testDigestB, now); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ClaimNextImageScan(now, 2); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.store.CompleteImageScan(testDigestB, "linux/amd64", shared.ImageScanStatusDone, "", "0.77.0", now,
		&shared.HealthImageScanResult{Medium: 1, Total: 1, JavaDBSkipped: true}, now); err != nil || !ok {
		t.Fatalf("complete digestB: ok=%v err=%v", ok, err)
	}

	p.app.reconcileImageScanWriteback(testDigestA, "linux/amd64")

	// 1. Verify direct store load preserves rows.
	storedResults, err := p.store.LoadHealthResults(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	var dbCheck *shared.HealthCheckResult
	for i := range storedResults {
		if storedResults[i].ID == "image.vuln" {
			dbCheck = &storedResults[i]
			break
		}
	}
	if dbCheck == nil || len(dbCheck.ImageVulnRows) != 1 || dbCheck.ImageVulnRowsTotal != 1 || dbCheck.ImageVulnCleanCount != 1 {
		t.Fatalf("expected persisted imageVulnRows from store, got %+v", dbCheck)
	}
	if dbCheck.ImageVulnRows[0].Container != "web" || dbCheck.ImageVulnRows[0].Exposure != shared.ImageVulnExposurePublished || dbCheck.ImageVulnRows[0].CriticalFixable != 2 || dbCheck.ImageVulnRows[0].HighFixable != 4 {
		t.Fatalf("unexpected persisted row: %+v", dbCheck.ImageVulnRows[0])
	}

	// 2. Verify GET /api/servers/{id}/health returns rows intact.
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("GET health: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	var apiCheck *shared.HealthCheckResult
	for i := range rep.Checks {
		if rep.Checks[i].ID == "image.vuln" {
			apiCheck = &rep.Checks[i]
			break
		}
	}
	if apiCheck == nil || len(apiCheck.ImageVulnRows) != 1 || apiCheck.ImageVulnRows[0].Container != "web" || apiCheck.ImageVulnCleanCount != 1 {
		t.Fatalf("expected imageVulnRows in API response, got %+v", apiCheck)
	}
}

func TestComputeHealthReportVersion_UnchangedByImageVulnRows(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	rep := &storedHealthReport{
		ServerID:         "srv-1",
		ScannedAt:        now,
		AgentVersion:     "0.6.40",
		EnrollGeneration: 2,
	}
	baseCheck := shared.HealthCheckResult{
		ID:       "image.vuln",
		Status:   shared.HealthStatusFail,
		Severity: shared.HealthSeverityHigh,
		Summary:  "发现 1 个容器镜像存在有修复版本的严重/高危漏洞（含对外暴露容器）",
		Actual:   "web（nginx:1.26.2，对外发布端口）：有修复版本 严重 1 / 高危 2，无修复版本 严重 0 / 高危 0，中危 3 / 低危 4",
	}
	withRows := baseCheck
	withRows.ImageVulnRows = []shared.HealthImageVulnRow{
		{
			Container:       "web",
			Image:           "nginx:1.26.2",
			Exposure:        shared.ImageVulnExposurePublished,
			ExposureNote:    "note",
			CriticalFixable: 1,
			HighFixable:     2,
			Medium:          3,
			Low:             4,
		},
	}
	withRows.ImageVulnRowsTotal = 1
	withRows.ImageVulnCleanCount = 3
	withRows.ImageVulnPending = []string{"worker"}

	vBefore := computeHealthReportVersion(rep, []shared.HealthCheckResult{baseCheck})
	vAfter := computeHealthReportVersion(rep, []shared.HealthCheckResult{withRows})
	if vBefore == "" || vBefore != vAfter {
		t.Fatalf("computeHealthReportVersion must not change when adding imageVulnRows: before=%q after=%q", vBefore, vAfter)
	}
}

func TestEvalImageScanFailedAndVuln_UnsupportedSplit_MmcatHk6Fixture(t *testing.T) {
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)

	// Build realistic mmcat-hk-6 container mix:
	// - 10 local builds (containerd, source=build)
	// - 2 unknown source (embyserver, ip)
	// - 1 failed remote scan (minio)
	// - 10 completed remote scans
	makeLocal := func(i int) shared.HealthDockerContainer {
		dig := testDigestHex(1000 + i)
		name := fmt.Sprintf("local-%02d", i+1)
		return shared.HealthDockerContainer{
			Name: name, Image: name + ":latest", RepoDigests: []string{name + "@" + dig},
			ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "build",
		}
	}
	cEmby := shared.HealthDockerContainer{
		Name: "embyserver", Image: "amilys/embyserver", RepoDigests: []string{"amilys/embyserver@" + testDigestHex(1100)},
		ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "unknown",
	}
	cIP := shared.HealthDockerContainer{
		Name: "ip", Image: "ip:latest", RepoDigests: []string{"ip@" + testDigestHex(1101)},
		ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "unknown",
	}
	dMinio := testDigestHex(1200)
	cMinio := shared.HealthDockerContainer{
		Name: "minio", Image: "minio/minio", RepoDigests: []string{"minio/minio@" + dMinio},
		ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "pull",
		ImagePullRepos: []string{"docker.io/minio/minio"},
	}

	var doneContainers []shared.HealthDockerContainer
	scans := map[imageScanKey]storedImageScan{
		{Digest: dMinio, Platform: "linux/amd64"}: {
			Digest: dMinio, Platform: "linux/amd64", Status: shared.ImageScanStatusFailed, FinishedAt: now,
			Error: "镜像仓库拒绝访问（可能为私有镜像、凭据无效，或 Docker Hub 上该仓库已不存在）",
		},
	}
	for i := 0; i < 10; i++ {
		d := testDigestHex(1300 + i)
		name := fmt.Sprintf("svc-%02d", i+1)
		doneContainers = append(doneContainers, shared.HealthDockerContainer{
			Name: name, Image: "postgres:15.20-bookworm", RepoDigests: []string{"postgres@" + d},
			ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "pull",
			ImagePullRepos: []string{"docker.io/library/postgres"},
		})
		res := &shared.HealthImageScanResult{Medium: 1, Total: 1, JavaDBSkipped: true}
		if i == 0 {
			res.CriticalFixable = 1
		}
		scans[imageScanKey{Digest: d, Platform: "linux/amd64"}] = storedImageScan{
			Digest: d, Platform: "linux/amd64", Status: shared.ImageScanStatusDone, FinishedAt: now, Result: res,
		}
	}

	var allWithFailed []shared.HealthDockerContainer
	for i := 0; i < 10; i++ {
		allWithFailed = append(allWithFailed, makeLocal(i))
	}
	allWithFailed = append(allWithFailed, cEmby, cIP, cMinio)
	allWithFailed = append(allWithFailed, doneContainers...)

	ctx := healthEvalContext{Now: now, TrivyConfigured: true, ImageScanEnabled: true, ImageScans: scans}

	// 1. image.scan_failed: 1 failed (minio) + 12 unsupported -> fail, only minio listed, 3-col table.
	sfFail := evalImageScanFailed(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: allWithFailed}}, ctx)
	if sfFail.Status != shared.HealthStatusFail || sfFail.Severity != shared.HealthSeverityInfo {
		t.Fatalf("want fail/info, got %s/%s", sfFail.Status, sfFail.Severity)
	}
	if sfFail.Summary != "1 个容器镜像扫描失败" {
		t.Fatalf("Summary=%q, want '1 个容器镜像扫描失败'", sfFail.Summary)
	}
	if !strings.Contains(sfFail.Actual, "minio（minio/minio）") || strings.Contains(sfFail.Actual, "local-01") || strings.Contains(sfFail.Actual, "embyserver") {
		t.Fatalf("Actual must list only minio: %q", sfFail.Actual)
	}
	if sfFail.Table == nil || len(sfFail.Table.Columns) != 3 || len(sfFail.Table.Rows) != 1 || sfFail.Table.Rows[0][0].Text != "minio" {
		t.Fatalf("expected 3-col 1-row table with minio, got %+v", sfFail.Table)
	}

	// 2. image.scan_failed: 0 failed + 12 unsupported + 10 done -> pass with coverage summary, no info count!
	var noFailed []shared.HealthDockerContainer
	for i := 0; i < 10; i++ {
		noFailed = append(noFailed, makeLocal(i))
	}
	noFailed = append(noFailed, cEmby, cIP)
	noFailed = append(noFailed, doneContainers...)
	sfPassWithUnsup := evalImageScanFailed(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: noFailed}}, ctx)
	if sfPassWithUnsup.Status != shared.HealthStatusPass || sfPassWithUnsup.Table != nil {
		t.Fatalf("0 failed + 12 unsupported want pass & nil table, got %+v", sfPassWithUnsup)
	}
	wantSummary := "全部 10 个可扫描镜像均已完成漏洞扫描（另有 12 个镜像不支持远程扫描）"
	if sfPassWithUnsup.Summary != wantSummary {
		t.Fatalf("Summary=%q, want %q", sfPassWithUnsup.Summary, wantSummary)
	}
	_, counts, _ := computeHealthGrade([]shared.HealthCheckResult{sfPassWithUnsup})
	if counts.Info != 0 || counts.Pass != 1 {
		t.Fatalf("unsupported-only scan_failed must not increment counts.Info: %+v", counts)
	}

	// 3. image.scan_failed: 0 failed + 0 unsupported + 10 done -> original pass wording preserved.
	sfAllDone := evalImageScanFailed(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: doneContainers}}, ctx)
	if sfAllDone.Status != shared.HealthStatusPass || sfAllDone.Summary != "全部 10 个容器镜像均已完成漏洞扫描" {
		t.Fatalf("0 failed + 0 unsupported want original pass wording, got %+v", sfAllDone)
	}

	// 4. evalImageVuln in fail, pass, and unknown (scanning) states carries ImageUnsupportedRows
	//    with unknown_source before local_build, and does not change Status/Severity/Summary/Actual.
	ivFailWithUnsup := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: noFailed}}, ctx)
	ivFailOnlyDone := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: doneContainers}}, ctx)
	if ivFailWithUnsup.Status != ivFailOnlyDone.Status || ivFailWithUnsup.Severity != ivFailOnlyDone.Severity || ivFailWithUnsup.Summary != ivFailOnlyDone.Summary || ivFailWithUnsup.Actual != ivFailOnlyDone.Actual {
		t.Fatalf("unsupported rows must not alter image.vuln verdict/summary/actual:\nwith: %+v\nonly: %+v", ivFailWithUnsup, ivFailOnlyDone)
	}
	if len(ivFailWithUnsup.ImageUnsupportedRows) != 12 || ivFailWithUnsup.ImageUnsupportedTotal != 0 {
		t.Fatalf("want 12 unsupported rows (total 0), got len=%d total=%d", len(ivFailWithUnsup.ImageUnsupportedRows), ivFailWithUnsup.ImageUnsupportedTotal)
	}
	// unknown_source (embyserver, ip) must precede local_build (local-01..local-10).
	if ivFailWithUnsup.ImageUnsupportedRows[0].Container != "embyserver" || ivFailWithUnsup.ImageUnsupportedRows[0].Kind != imageUnsupportedUnknownSource || ivFailWithUnsup.ImageUnsupportedRows[1].Container != "ip" || ivFailWithUnsup.ImageUnsupportedRows[2].Kind != imageUnsupportedLocalBuild {
		t.Fatalf("unexpected unsupported sort order: %+v", ivFailWithUnsup.ImageUnsupportedRows[:3])
	}

	// Pass branch carries ImageUnsupportedRows too.
	cleanScans := map[imageScanKey]storedImageScan{}
	for k, v := range scans {
		cp := v
		if cp.Result != nil {
			cp.Result = &shared.HealthImageScanResult{Medium: 1, Total: 1, JavaDBSkipped: true}
		}
		cleanScans[k] = cp
	}
	ctxClean := ctx
	ctxClean.ImageScans = cleanScans
	ivPass := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: noFailed}}, ctxClean)
	if ivPass.Status != shared.HealthStatusPass || len(ivPass.ImageUnsupportedRows) != 12 {
		t.Fatalf("pass branch want pass + 12 unsupported rows, got status=%s len=%d", ivPass.Status, len(ivPass.ImageUnsupportedRows))
	}

	// Scanning (unknown) branch carries ImageUnsupportedRows too.
	dPending := testDigestHex(1400)
	cPending := shared.HealthDockerContainer{
		Name: "scanning-one", Image: "redis:7", RepoDigests: []string{"redis@" + dPending},
		ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "pull",
		ImagePullRepos: []string{"docker.io/library/redis"},
	}
	ctxPending := ctxClean
	ctxPending.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: dPending, Platform: "linux/amd64"}: {Digest: dPending, Platform: "linux/amd64", Status: shared.ImageScanStatusRunning},
	}
	ivPending := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{makeLocal(0), cEmby, cPending}}}, ctxPending)
	if ivPending.Status != shared.HealthStatusUnknown || !ivPending.ImageScanPending || len(ivPending.ImageUnsupportedRows) != 2 {
		t.Fatalf("scanning branch want unknown+pending+2 unsupported rows, got %+v", ivPending)
	}

	// Precheck failure (Trivy unconfigured or disabled) must NOT attach ImageUnsupportedRows.
	ctxOff := ctx
	ctxOff.TrivyConfigured = false
	if ivOff := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: noFailed}}, ctxOff); len(ivOff.ImageUnsupportedRows) != 0 {
		t.Fatalf("unconfigured Trivy must not attach ImageUnsupportedRows")
	}
	ctxDisabled := ctx
	ctxDisabled.ImageScanEnabled = false
	if ivDis := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: noFailed}}, ctxDisabled); len(ivDis.ImageUnsupportedRows) != 0 {
		t.Fatalf("disabled image scan must not attach ImageUnsupportedRows")
	}

	// Truncation at 64 unsupported rows sets ImageUnsupportedTotal.
	manyUnsup := make([]shared.HealthDockerContainer, 0, 71)
	for i := 0; i < 70; i++ {
		manyUnsup = append(manyUnsup, makeLocal(i))
	}
	manyUnsup = append(manyUnsup, doneContainers[0])
	ivTrunc := evalImageVuln(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: manyUnsup}}, ctx)
	if len(ivTrunc.ImageUnsupportedRows) != 64 || ivTrunc.ImageUnsupportedTotal != 70 {
		t.Fatalf("want 64 truncated unsupported rows with total=70, got len=%d total=%d", len(ivTrunc.ImageUnsupportedRows), ivTrunc.ImageUnsupportedTotal)
	}
}

func TestEvalImageVuln_NoRemotelyScannableImages(t *testing.T) {
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)

	makeLocal := func(i int) shared.HealthDockerContainer {
		dig := testDigestHex(1500 + i)
		name := fmt.Sprintf("local-app-%d", i+1)
		return shared.HealthDockerContainer{
			Name: name, Image: name + ":latest", RepoDigests: []string{name + "@" + dig},
			ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "build",
		}
	}

	// Case 1: Only unsupported images (3 local_build, 0 done, 0 failed):
	//   - image.vuln -> na, exact summary, empty Actual, 3 ImageUnsupportedRows
	//   - image.scan_failed -> pass, exact summary (NOT "全部 0 个可扫描镜像...")
	//   - computeHealthGrade does NOT mark incomplete
	onlyLocal := []shared.HealthDockerContainer{makeLocal(0), makeLocal(1), makeLocal(2)}
	factsOnlyLocal := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: onlyLocal},
	}
	ctx := healthEvalContext{Now: now, TrivyConfigured: true, ImageScanEnabled: true}

	iv := evalImageVuln(factsOnlyLocal, ctx)
	wantSummary := "没有可远程扫描的容器镜像（3 个镜像不支持远程扫描）"
	if iv.Status != shared.HealthStatusNA {
		t.Fatalf("only unsupported image.vuln want na, got %s (%+v)", iv.Status, iv)
	}
	if iv.Summary != wantSummary {
		t.Fatalf("only unsupported image.vuln Summary=%q, want %q", iv.Summary, wantSummary)
	}
	if iv.Actual != "" {
		t.Fatalf("only unsupported image.vuln Actual want empty, got %q", iv.Actual)
	}
	if len(iv.ImageUnsupportedRows) != 3 || iv.ImageUnsupportedTotal != 0 {
		t.Fatalf("only unsupported image.vuln want 3 ImageUnsupportedRows (total 0), got len=%d total=%d", len(iv.ImageUnsupportedRows), iv.ImageUnsupportedTotal)
	}
	for _, r := range iv.ImageUnsupportedRows {
		if r.Kind != imageUnsupportedLocalBuild {
			t.Fatalf("want local_build kind, got %+v", r)
		}
	}

	sf := evalImageScanFailed(factsOnlyLocal, ctx)
	if sf.Status != shared.HealthStatusPass {
		t.Fatalf("only unsupported image.scan_failed want pass, got %s (%+v)", sf.Status, sf)
	}
	if sf.Summary != wantSummary {
		t.Fatalf("only unsupported image.scan_failed Summary=%q, want %q", sf.Summary, wantSummary)
	}
	if sf.Table != nil {
		t.Fatalf("only unsupported image.scan_failed want nil Table, got %+v", sf.Table)
	}

	// Even with minimal passing checks (where 1 unknown would exceed the 1/3 threshold),
	// image.vuln=na must NOT cause computeHealthGrade to return incomplete.
	grade, counts, incReason := computeHealthGrade([]shared.HealthCheckResult{
		{ID: "patch.security", Status: shared.HealthStatusPass, Severity: shared.HealthSeverityHigh},
		iv,
		sf,
	})
	if grade != shared.HealthGradeGood || incReason != "" {
		t.Fatalf("only unsupported images must not cause incomplete grade: grade=%s reason=%q counts=%+v", grade, incReason, counts)
	}
	if counts.Unknown != 0 || counts.NA != 1 || counts.Pass != 2 {
		t.Fatalf("unexpected counts for only-unsupported checks: %+v", counts)
	}

	// Case 2: 1 failed + 2 unsupported, 0 done -> image.vuln remains unknown with scan_failed pointer.
	dFail := testDigestHex(1600)
	cFail := shared.HealthDockerContainer{
		Name: "private-svc", Image: "private/svc:1.0", RepoDigests: []string{"private/svc@" + dFail},
		ImageOS: "linux", ImageArch: "amd64", ImageStore: "containerd", ImageSource: "pull",
		ImagePullRepos: []string{"docker.io/private/svc"},
	}
	ctxWithFail := ctx
	ctxWithFail.ImageScans = map[imageScanKey]storedImageScan{
		{Digest: dFail, Platform: "linux/amd64"}: {
			Digest: dFail, Platform: "linux/amd64", Status: shared.ImageScanStatusFailed, FinishedAt: now,
			Error: "镜像仓库拒绝访问（可能为私有镜像、凭据无效，或 Docker Hub 上该仓库已不存在）",
		},
	}
	factsMixed := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers:    []shared.HealthDockerContainer{cFail, makeLocal(0), makeLocal(1)},
		},
	}

	ivFail := evalImageVuln(factsMixed, ctxWithFail)
	if ivFail.Status != shared.HealthStatusUnknown || ivFail.ImageScanPending {
		t.Fatalf("1 failed + 2 unsupported want unknown (not pending), got %+v", ivFail)
	}
	if ivFail.Summary != "运行中的容器均未能完成镜像漏洞扫描" {
		t.Fatalf("unexpected Summary: %q", ivFail.Summary)
	}
	if ivFail.Actual != "请查看「容器镜像扫描失败」检查项了解具体原因" {
		t.Fatalf("unexpected Actual: %q", ivFail.Actual)
	}
	if len(ivFail.ImageUnsupportedRows) != 2 {
		t.Fatalf("want 2 ImageUnsupportedRows alongside failed scan, got %d", len(ivFail.ImageUnsupportedRows))
	}

	sfFail := evalImageScanFailed(factsMixed, ctxWithFail)
	if sfFail.Status != shared.HealthStatusFail || sfFail.Summary != "1 个容器镜像扫描失败" {
		t.Fatalf("1 failed + 2 unsupported image.scan_failed want fail/1, got %+v", sfFail)
	}
}
