package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestMatchVersionCycleLongestPrefixAndNumericComparison(t *testing.T) {
	snap := buildVersionDataSnapshot(nil, loadBuiltinVersionData())

	cases := []struct {
		product   string
		version   string
		wantCycle string
		wantMatch bool
	}{
		{"postgresql", "16.4", "16", true},
		{"mariadb", "10.11.6", "10.11", true},
		{"nginx", "1.26.2", "1.26", true},
		{"redis", "7.2.4-bookworm", "7.2", true},
		{"docker-engine", "26.1.4", "26.1", true},
		{"docker-engine", "27.3.1", "27", true},
		{"postgresql", "99.1.0", "", false},
	}
	for _, tc := range cases {
		rp, ok := snap.getProduct(tc.product)
		if !ok {
			t.Fatalf("builtin missing product %s", tc.product)
		}
		cyc, matched := matchVersionCycle(rp.Data.Cycles, tc.version)
		if matched != tc.wantMatch || cyc.Cycle != tc.wantCycle {
			t.Fatalf("%s %s: got (%q, %v), want (%q, %v)", tc.product, tc.version, cyc.Cycle, matched, tc.wantCycle, tc.wantMatch)
		}
	}

	// Numeric segment comparisons ignore suffixes.
	if cmp, ok := compareNumericVersion("16.4", "16.16"); !ok || cmp >= 0 {
		t.Fatalf("16.4 vs 16.16: want <0, got (%d, %v)", cmp, ok)
	}
	if cmp, ok := compareNumericVersion("7.2.4-bookworm", "7.2.4"); !ok || cmp != 0 {
		t.Fatalf("7.2.4-bookworm vs 7.2.4: want 0, got (%d, %v)", cmp, ok)
	}
	if cmp, ok := compareNumericVersion("1.26.2-alpine", "1.26.3"); !ok || cmp >= 0 {
		t.Fatalf("1.26.2-alpine vs 1.26.3: want <0, got (%d, %v)", cmp, ok)
	}
}

func TestEvalAppEOLAndAppPatchBehind(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	snap := buildVersionDataSnapshot(nil, loadBuiltinVersionData())
	ctx := healthEvalContext{Now: now, VersionData: snap}

	// Verify both new checks are registered and ignorable.
	for _, id := range []string{"app.eol", "app.patch_behind"} {
		if !isKnownHealthCheckID(id) {
			t.Fatalf("%s missing from isKnownHealthCheckID", id)
		}
	}

	// 1. Old Agent format (Docker == nil && Apps == nil) -> NA with upgrade message.
	oldFacts := shared.HealthFacts{OSFamily: "ubuntu"}
	for _, r := range []shared.HealthCheckResult{evalAppEOL(oldFacts, ctx), evalAppPatchBehind(oldFacts, ctx)} {
		if r.Status != shared.HealthStatusNA || r.Summary != agentUpgradeRequiredSummary() {
			t.Fatalf("old format %s: want na, got %+v", r.ID, r)
		}
	}

	// 2. Exposed EOL container -> app.eol fail/high (+ UFW bypass note), NOT duplicated in app.patch_behind!
	eolExposed := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1", // current maintained Docker Engine
			Containers: []shared.HealthDockerContainer{{
				Name:       "pg-old",
				Image:      "postgres:14.10-alpine",
				VersionEnv: map[string]string{"PG_VERSION": "14.10"},
				Ports:      []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"}},
			}},
		},
	}
	rEOL := evalAppEOL(eolExposed, ctx)
	if rEOL.Status != shared.HealthStatusFail || rEOL.Severity != shared.HealthSeverityHigh ||
		!strings.Contains(rEOL.Actual, "pg-old") || !strings.Contains(rEOL.Actual, "2026-11-12") || !strings.Contains(rEOL.Actual, "UFW") {
		t.Fatalf("exposed EOL pg-old unexpected: %+v", rEOL)
	}
	if rEOL.Remediation == nil || !strings.Contains(rEOL.Remediation.Debian, "docker inspect") {
		t.Fatalf("app.eol remediation should give read-only inspect guidance, got %+v", rEOL.Remediation)
	}
	// Crucial: EOL container (14.10 < 14.25) MUST NOT be reported again in app.patch_behind!
	if rPB := evalAppPatchBehind(eolExposed, ctx); rPB.Status != shared.HealthStatusPass {
		t.Fatalf("EOL pg-old must NOT be duplicated in app.patch_behind, got %+v", rPB)
	}

	// 3. Internal-only (loopback) EOL container -> app.eol fail/medium.
	eolInternal := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1",
			Containers: []shared.HealthDockerContainer{{
				Name:  "redis-old",
				Image: "redis:8.0.6-bookworm",
				Ports: []shared.HealthDockerPort{{HostIP: "127.0.0.1", HostPort: 6379, ContainerPort: 6379, Proto: "tcp"}},
			}},
		},
	}
	if r := evalAppEOL(eolInternal, ctx); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
		t.Fatalf("internal EOL container want fail/medium, got %+v", r)
	}

	// 4. EOL Docker Engine -> app.eol fail/medium.
	eolDocker := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "27.5.1", // EOL 2025-05-03
		},
	}
	if r := evalAppEOL(eolDocker, ctx); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium || !strings.Contains(r.Actual, "Docker Engine") {
		t.Fatalf("EOL Docker Engine want fail/medium, got %+v", r)
	}

	// 5. Expiring within 90 days (MariaDB 13.0 EOL 2026-12-31 on 2026-12-06 = 25d left):
	//    NOT failed in app.eol, but marked expiring_soon in Software Versions!
	expiringFacts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1",
			Containers: []shared.HealthDockerContainer{{
				Name:       "mdb-soon",
				Image:      "mariadb:13.0.2",
				VersionEnv: map[string]string{"MARIADB_VERSION": "13.0.2"},
			}},
		},
	}
	if r := evalAppEOL(expiringFacts, ctx); r.Status != shared.HealthStatusPass || !strings.Contains(r.Actual, "即将停止维护") {
		t.Fatalf("expiring-soon (<90d) must pass app.eol and note upcoming EOL, got %+v", r)
	}
	swRows := buildServerSoftwareVersions(shared.Server{AgentVersion: "0.6.37"}, &expiringFacts, "0.6.37", snap, now)
	foundExpiring := false
	for _, sw := range swRows {
		if sw.Source == "容器 mdb-soon" {
			foundExpiring = sw.SupportStatus == shared.SoftwareSupportExpiringSoon && sw.SupportEOLDate == "2026-12-31"
		}
	}
	if !foundExpiring {
		t.Fatalf("expected mdb-soon SoftwareVersions row to have supportStatus=expiring_soon, got %+v", swRows)
	}

	// 6. app.patch_behind: exposed -> medium; internal -> low; up-to-date -> pass.
	behindExposed := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1",
			Containers: []shared.HealthDockerContainer{{
				Name:       "pg-main",
				Image:      "postgres:16.4-alpine",
				VersionEnv: map[string]string{"PG_VERSION": "16.4"},
				Ports:      []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"}},
			}},
		},
	}
	rPBExp := evalAppPatchBehind(behindExposed, ctx)
	if rPBExp.Status != shared.HealthStatusFail || rPBExp.Severity != shared.HealthSeverityMedium || !strings.Contains(rPBExp.Actual, "16.4 → 16.16") {
		t.Fatalf("exposed patch_behind want fail/medium 16.4 -> 16.16, got %+v", rPBExp)
	}

	behindInternal := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.1.0", // behind 29.10.1
			Containers: []shared.HealthDockerContainer{{
				Name:  "pg-local",
				Image: "postgres:16.16-alpine",
			}},
		},
	}
	if r := evalAppPatchBehind(behindInternal, ctx); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow || !strings.Contains(r.Actual, "29.1.0 → 29.10.1") {
		t.Fatalf("internal/docker patch_behind want fail/low, got %+v", r)
	}

	upToDate := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1",
			Containers: []shared.HealthDockerContainer{{
				Name:  "redis-ok",
				Image: "redis:7.4.12-bookworm",
			}},
		},
	}
	if r := evalAppPatchBehind(upToDate, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("up-to-date container want pass, got %+v", r)
	}

	// 7. Unmatched cycle -> unknown (never guess).
	unmatched := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.1",
			Containers: []shared.HealthDockerContainer{{
				Name:  "pg-future",
				Image: "postgres:99.1-alpine",
			}},
		},
	}
	if r := evalAppEOL(unmatched, ctx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("unmatched cycle app.eol want unknown, got %+v", r)
	}
	if r := evalAppPatchBehind(unmatched, ctx); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("unmatched cycle app.patch_behind want unknown, got %+v", r)
	}
}

func TestPatchEOLUsesVersionDataAndFallsBackToBuiltInTable(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	hasPatches := &shared.HealthPatchFacts{PackageManager: "apt"}

	// 1. Version data includes cycles NOT in Phase B's handwritten table (e.g. Ubuntu 25.10 EOL 2026-07-01, Alpine 3.24 EOL 2028-06-01).
	fullSnap := buildVersionDataSnapshot(nil, loadBuiltinVersionData())
	ctxFull := healthEvalContext{Now: now, VersionData: fullSnap}
	if r := evalPatchEOL(shared.HealthFacts{OSID: "ubuntu", OSVersion: "25.10", Patches: hasPatches}, ctxFull); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
		t.Fatalf("ubuntu 25.10 from version data should fail high, got %+v", r)
	}
	if r := evalPatchEOL(shared.HealthFacts{OSID: "alpine", OSVersion: "3.24.4", Patches: &shared.HealthPatchFacts{PackageManager: "apk"}}, ctxFull); r.Status != shared.HealthStatusPass {
		t.Fatalf("alpine 3.24 from version data should pass, got %+v", r)
	}

	// 2. Empty version data snapshot -> falls back cleanly to Phase B handwritten builtInOSEOLTable!
	emptySnap := &versionDataSnapshot{Products: map[string]resolvedVersionProduct{}}
	ctxFallback := healthEvalContext{Now: now, VersionData: emptySnap}
	if r := evalPatchEOL(shared.HealthFacts{OSID: "ubuntu", OSVersion: "24.04", Patches: hasPatches}, ctxFallback); r.Status != shared.HealthStatusPass {
		t.Fatalf("fallback ubuntu 24.04 should pass via handwritten table, got %+v", r)
	}
	if r := evalPatchEOL(shared.HealthFacts{OSID: "debian", OSVersion: "11", Patches: hasPatches}, ctxFallback); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityHigh {
		t.Fatalf("fallback debian 11 should fail high via handwritten table, got %+v", r)
	}
}

func TestFleetSoftwareAggregationAPIAndColumns(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	// Unauthenticated request to GET /api/health/software must be rejected (401).
	reqUnauth := httptest.NewRequest("GET", "/api/health/software", nil)
	recUnauth := httptest.NewRecorder()
	p.handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/health/software: want 401, got %d", recUnauth.Code)
	}

	// Create 4 servers:
	//  - s1: Ubuntu 24.04 (maintained), OpenSSH up-to-date, postgres 16.4 (behind), sing-box 1.12.4
	//  - s2: Ubuntu 24.04 (maintained), OpenSSH has security update, postgres 14.10 (EOL), sing-box 1.14.4
	//  - s3: Supported, unscanned (counts in totalSupported, NOT scannedServers)
	//  - s4: Offline-managed (unsupported -> excluded from both)
	f1 := cleanPhaseCFacts(now)
	f1.OSID, f1.OSVersion, f1.OSFamily = "ubuntu", "24.04", "ubuntu"
	f1.Apps = &shared.HealthAppsFacts{
		PackagesChecked: true,
		Packages: []shared.HealthPackageVersion{
			{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.8", Origin: shared.PackageOriginDistro},
			{Name: "nginx", Version: "1.24.0-2ubuntu7", Origin: shared.PackageOriginDistro},
		},
	}
	f1.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "29.10.1",
		Containers: []shared.HealthDockerContainer{{
			Name:       "pg-main",
			Image:      "postgres:16.4-alpine",
			VersionEnv: map[string]string{"PG_VERSION": "16.4"},
		}},
	}
	s1 := seedHealthServerAndUpload(t, p, "jp-1", "tok-fleet-1", f1, now, "70000000000000000000000000000001")
	s1.CoreVersion = "1.12.4"
	_ = p.store.PutServer(s1)

	f2 := cleanPhaseCFacts(now)
	f2.OSID, f2.OSVersion, f2.OSFamily = "ubuntu", "24.04", "ubuntu"
	f2.Apps = &shared.HealthAppsFacts{
		PackagesChecked: true,
		Packages: []shared.HealthPackageVersion{
			{Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.10", Candidate: "1:8.9p1-3ubuntu0.12", CandidateSecurity: true, Origin: shared.PackageOriginDistro},
		},
	}
	f2.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "29.10.1",
		Containers: []shared.HealthDockerContainer{{
			Name:       "pg-legacy",
			Image:      "postgres:14.10-alpine",
			VersionEnv: map[string]string{"PG_VERSION": "14.10"},
		}},
	}
	s2 := seedHealthServerAndUpload(t, p, "us-2", "tok-fleet-2", f2, now, "70000000000000000000000000000002")
	s2.CoreVersion = shared.PinnedSingBoxVersion
	_ = p.store.PutServer(s2)

	// s3: supported, unscanned
	_ = seedOnlineHealthServer(t, p, "sg-3-unscanned", "tok-fleet-3", now)
	// s4: unsupported (offline managed)
	_ = p.store.PutServer(shared.Server{
		ID:             ID(),
		Name:           "off-4",
		ManagementMode: "offline",
		Status:         "online",
	})

	// Check single-server SoftwareVersions new columns on s1.
	code, detBody := healthAPICall(p, "GET", "/api/servers/"+s1.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("GET s1 detail: %d %s", code, detBody)
	}
	var det shared.ServerHealthReport
	if err := json.Unmarshal([]byte(detBody), &det); err != nil {
		t.Fatalf("unmarshal s1 detail: %v", err)
	}
	bySw := map[string]shared.HealthSoftwareVersion{}
	for _, sw := range det.SoftwareVersions {
		bySw[sw.Source+":"+sw.Name] = sw
	}
	if sb := bySw["面板组件:sing-box"]; sb.UpstreamLatest != "1.14.8" || sb.CandidateVersion != shared.PinnedSingBoxVersion || !sb.CandidatePinned || sb.SupportStatus != shared.SoftwareSupportNone {
		t.Fatalf("sing-box software row unexpected: %+v", sb)
	}
	if ng := bySw["系统包:nginx"]; !ng.UpstreamRefOnly || ng.UpstreamLatest == "" || ng.SupportStatus != shared.SoftwareSupportMaintained {
		t.Fatalf("nginx system package row unexpected: %+v", ng)
	}
	if pg := bySw["容器 pg-main:PostgreSQL"]; pg.CandidateVersion != "16.16" || !pg.PatchBehind || pg.UpstreamLatest != "19.0" || pg.SupportStatus != shared.SoftwareSupportMaintained {
		t.Fatalf("postgres container row unexpected: %+v", pg)
	}

	// Check GET /api/health/software aggregation.
	code, body := healthAPICall(p, "GET", "/api/health/software", nil)
	if code != 200 {
		t.Fatalf("GET /api/health/software: %d %s", code, body)
	}
	var fleet shared.HealthFleetSoftwareResponse
	if err := json.Unmarshal([]byte(body), &fleet); err != nil {
		t.Fatalf("unmarshal fleet: %v", err)
	}
	if fleet.ScannedServers != 2 || fleet.TotalSupported != 3 {
		t.Fatalf("want scannedServers=2 totalSupported=3, got %d/%d", fleet.ScannedServers, fleet.TotalSupported)
	}
	itemByName := map[string]shared.HealthFleetSoftwareItem{}
	for _, item := range fleet.Items {
		itemByName[item.Name] = item
	}
	sshItem, ok := itemByName["OpenSSH"]
	if !ok || sshItem.TotalServers != 2 || len(sshItem.Versions) != 2 {
		t.Fatalf("OpenSSH fleet item unexpected: %+v", sshItem)
	}
	verMap := func(item shared.HealthFleetSoftwareItem) map[string]shared.HealthFleetSoftwareVersion {
		m := map[string]shared.HealthFleetSoftwareVersion{}
		for _, v := range item.Versions {
			m[v.Version] = v
		}
		return m
	}
	sshVers := verMap(sshItem)
	if v := sshVers["1:8.9p1-3ubuntu0.10"]; !v.HasSecurityUpdate || v.Count != 1 || len(v.Servers) != 1 || v.Servers[0].ServerName != "us-2" {
		t.Fatalf("OpenSSH vulnerable bucket unexpected: %+v", v)
	}
	pgVers := verMap(itemByName["PostgreSQL"])
	if v := pgVers["16.4"]; !v.PatchBehind || v.EOL || v.Count != 1 || v.Servers[0].ServerName != "jp-1" {
		t.Fatalf("PostgreSQL 16.4 bucket unexpected: %+v", v)
	}
	if v := pgVers["14.10"]; !v.EOL || v.PatchBehind || v.Count != 1 || v.Servers[0].ServerName != "us-2" {
		t.Fatalf("PostgreSQL 14.10 EOL bucket unexpected (must set EOL=true, PatchBehind=false): %+v", v)
	}
}

func TestHealthOverviewDoesNotReadFacts(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	// Seed scanned server with failures, scanned clean server, unscanned server, and unsupported server.
	fFail := cleanPhaseCFacts(now)
	fFail.SSH.Global["permitemptypasswords"] = "yes"
	fFail.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "29.10.1",
		Containers: []shared.HealthDockerContainer{{
			Name:       "pg",
			Image:      "postgres:16.4-alpine",
			VersionEnv: map[string]string{"PG_VERSION": "16.4"},
		}},
	}
	sFail := seedHealthServerAndUpload(t, p, "srv-fail", "tok-ov-1", fFail, now, "91000000000000000000000000000001")

	fClean := cleanPhaseCFacts(now)
	sClean := seedHealthServerAndUpload(t, p, "srv-clean", "tok-ov-2", fClean, now, "91000000000000000000000000000002")

	_ = seedOnlineHealthServer(t, p, "srv-unscanned", "tok-ov-3", now)
	_ = p.store.PutServer(shared.Server{
		ID:             ID(),
		Name:           "srv-offline",
		ManagementMode: "offline",
		Status:         "online",
	})

	// Capture baseline GET /api/health output before touching facts.
	code, beforeBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("baseline GET /api/health: %d %s", code, beforeBody)
	}
	var before shared.HealthOverviewResponse
	if err := json.Unmarshal([]byte(beforeBody), &before); err != nil {
		t.Fatalf("unmarshal baseline overview: %v", err)
	}
	byID := map[string]shared.ServerHealthSummary{}
	for _, item := range before.Servers {
		byID[item.ServerID] = item
	}
	if byID[sFail.ID].Grade != shared.HealthGradeCritical || byID[sFail.ID].ScannedAt == nil || byID[sFail.ID].AgentVersion != shared.HealthMinAgentVersion {
		t.Fatalf("unexpected sFail overview summary: %+v", byID[sFail.ID])
	}
	if byID[sClean.ID].Grade != shared.HealthGradeGood || byID[sClean.ID].ScannedAt == nil {
		t.Fatalf("unexpected sClean overview summary: %+v", byID[sClean.ID])
	}

	// Corrupt facts & errors columns in mui_health_reports with unparseable non-JSON garbage.
	if _, err := p.store.DB.Exec(`UPDATE mui_health_reports SET facts = '{not valid json!!!', errors = '{broken'`); err != nil {
		t.Fatalf("corrupt facts column: %v", err)
	}

	// Confirm LoadAllHealthReportMeta succeeds and reads metadata cleanly.
	meta, err := p.store.LoadAllHealthReportMeta()
	if err != nil {
		t.Fatalf("LoadAllHealthReportMeta: %v", err)
	}
	if len(meta) != 2 || meta[sFail.ID].AgentVersion != shared.HealthMinAgentVersion || meta[sFail.ID].ScannedAt.IsZero() {
		t.Fatalf("unexpected report meta: %+v", meta)
	}

	// GET /api/health must still return 200 and produce the exact same response.
	code, afterBody := healthAPICall(p, "GET", "/api/health", nil)
	if code != 200 {
		t.Fatalf("GET /api/health after corrupting facts: %d %s", code, afterBody)
	}
	if afterBody != beforeBody {
		t.Fatalf("overview output changed after corrupting facts:\nbefore=%s\nafter=%s", beforeBody, afterBody)
	}
}

func TestAppPatchBehindFloatingMajorImageTag(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	snap := buildVersionDataSnapshot(nil, loadBuiltinVersionData())
	ctx := healthEvalContext{Now: now, VersionData: snap}

	// 1. postgres:16 & nginx:1.30-alpine (no VersionEnv): floating major/minor tags ->
	//    NOT patch-behind, app.eol evaluates normally (maintained), software table shows "—" + note.
	factsMajorTag := shared.HealthFacts{
		OSID: "ubuntu", OSVersion: "24.04", OSFamily: "ubuntu",
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:  "pg-rolling",
				Image: "postgres:16",
			}, {
				Name:  "web-rolling",
				Image: "nginx:1.30-alpine",
			}},
		},
	}
	if r := evalAppPatchBehind(factsMajorTag, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("floating major tags (postgres:16, nginx:1.30-alpine) must not fail app.patch_behind, got %+v", r)
	}
	if r := evalAppEOL(factsMajorTag, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("postgres:16 / nginx:1.30-alpine eol check unexpected: %+v", r)
	}
	swRows := buildServerSoftwareVersions(shared.Server{}, &factsMajorTag, "", snap, now)
	bySource := map[string]shared.HealthSoftwareVersion{}
	for _, sw := range swRows {
		bySource[sw.Source] = sw
	}
	if pg := bySource["容器 pg-rolling"]; pg.CandidateVersion != "" || pg.CandidateNote != "标签只固定到大版本" || pg.PatchBehind || pg.SupportStatus != shared.SoftwareSupportMaintained {
		t.Fatalf("postgres:16 software row unexpected: %+v", pg)
	}
	if ng := bySource["容器 web-rolling"]; ng.CandidateVersion != "" || ng.CandidateNote != "标签只固定到大版本" || ng.PatchBehind || ng.SupportStatus != shared.SoftwareSupportMaintained {
		t.Fatalf("nginx:1.30-alpine software row unexpected: %+v", ng)
	}

	// 2. postgres:14 (no VersionEnv, EOL cycle 14): floating major tag STILL triggers app.eol!
	factsEOLMajorTag := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:  "pg-old-major",
				Image: "postgres:14",
			}},
		},
	}
	if r := evalAppEOL(factsEOLMajorTag, ctx); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
		t.Fatalf("EOL floating major tag postgres:14 must still fail app.eol: %+v", r)
	}
	if r := evalAppPatchBehind(factsEOLMajorTag, ctx); r.Status != shared.HealthStatusPass {
		t.Fatalf("EOL floating major tag postgres:14 must not fail app.patch_behind: %+v", r)
	}

	// 3. postgres:16.4 (no VersionEnv): pinned minor tag with full segment count -> MUST report behind!
	factsPinnedTag := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:  "pg-pinned",
				Image: "postgres:16.4",
			}},
		},
	}
	if r := evalAppPatchBehind(factsPinnedTag, ctx); r.Status != shared.HealthStatusFail || !strings.Contains(r.Actual, "16.4 → 16.16") {
		t.Fatalf("postgres:16.4 (no env) must fail app.patch_behind: %+v", r)
	}
	swPinned := buildServerSoftwareVersions(shared.Server{}, &factsPinnedTag, "", snap, now)
	if len(swPinned) != 1 || swPinned[0].CandidateVersion != "16.16" || swPinned[0].CandidateNote != "" || !swPinned[0].PatchBehind {
		t.Fatalf("postgres:16.4 software row unexpected: %+v", swPinned)
	}

	// 4. postgres:16 WITH PG_VERSION=16.4: version came from env var -> MUST report behind!
	factsEnvVer := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:       "pg-env",
				Image:      "postgres:16",
				VersionEnv: map[string]string{"PG_VERSION": "16.4"},
			}},
		},
	}
	if r := evalAppPatchBehind(factsEnvVer, ctx); r.Status != shared.HealthStatusFail || !strings.Contains(r.Actual, "16.4 → 16.16") {
		t.Fatalf("postgres:16 with PG_VERSION=16.4 must fail app.patch_behind: %+v", r)
	}
	swEnv := buildServerSoftwareVersions(shared.Server{}, &factsEnvVer, "", snap, now)
	if len(swEnv) != 1 || swEnv[0].CandidateVersion != "16.16" || swEnv[0].CandidateNote != "" || !swEnv[0].PatchBehind {
		t.Fatalf("PG_VERSION=16.4 software row unexpected: %+v", swEnv)
	}
}
