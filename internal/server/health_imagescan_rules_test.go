package server

import (
	"context"
	"encoding/json"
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

	// 7. image.scan_failed: one failed + one unsupported -> fail/info with reasons; all done -> pass.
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
	if !strings.Contains(resScanFail.Actual, "web（nginx:1.26.2）：镜像仓库拒绝访问") || !strings.Contains(resScanFail.Actual, "custom-local（mybuild:dev）") {
		t.Fatalf("unexpected image.scan_failed Actual: %q", resScanFail.Actual)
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
