package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestHealthResultTable_AddPanicTruncationAndSanitize(t *testing.T) {
	tbl := newHealthTable(
		shared.HealthTableColumn{Label: "列一", Kind: shared.HealthTableColText},
		shared.HealthTableColumn{Label: "列二", Kind: shared.HealthTableColMono},
	)

	// Mismatched cell count must panic.
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		tbl.Add(shared.HealthTableCell{Text: "only-one"})
	}()
	if !panicked {
		t.Fatal("expected HealthResultTable.Add to panic when cell count != column count")
	}

	// Sanitization and 256-rune cap.
	longText := "\x1b[31m" + strings.Repeat("a", 300)
	longTitle := "\x1b[32m" + strings.Repeat("b", 300)
	tbl.Add(
		shared.HealthTableCell{Text: longText, Title: longTitle},
		shared.HealthTableCell{Text: "ok"},
	)
	if got := tbl.Rows[0][0]; len([]rune(got.Text)) != 256 || strings.Contains(got.Text, "\x1b") || len([]rune(got.Title)) != 256 {
		t.Fatalf("cell not sanitized/capped to 256: textLen=%d titleLen=%d", len([]rune(got.Text)), len([]rune(got.Title)))
	}
	if tbl.RowsTotal != 0 {
		t.Fatalf("RowsTotal must remain 0 before truncation, got %d", tbl.RowsTotal)
	}

	// Fill up to 70 rows total -> capped at 64 with RowsTotal=70.
	for i := 1; i < 70; i++ {
		tbl.Add(
			shared.HealthTableCell{Text: fmt.Sprintf("r-%d", i)},
			shared.HealthTableCell{Text: "v"},
		)
	}
	if len(tbl.Rows) != shared.MaxHealthTableRows {
		t.Fatalf("want %d rows, got %d", shared.MaxHealthTableRows, len(tbl.Rows))
	}
	if tbl.RowsTotal != 70 {
		t.Fatalf("want RowsTotal=70, got %d", tbl.RowsTotal)
	}

	// AddNote deduplicates and drops empty strings.
	tbl.AddNote("note A")
	tbl.AddNote("note A")
	tbl.AddNote("   ")
	tbl.AddNote("note B")
	if len(tbl.Notes) != 2 || tbl.Notes[0] != "note A" || tbl.Notes[1] != "note B" {
		t.Fatalf("unexpected Notes: %+v", tbl.Notes)
	}
}

func TestEvalAppEOL_TableNotesSortingAndActualSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	boolFalse := false
	boolTrue := true

	snap := buildVersionDataSnapshot(nil, builtinVersionDataFile{
		GeneratedAt: "2026-12-12",
		Products: map[string]productVersionData{
			"nginx": {
				Product: "nginx",
				Cycles: []versionCycle{
					{Cycle: "1.24", EOLDate: "2025-06-24", Latest: "1.24.0"},
					{Cycle: "1.28", EOLDate: "2027-06-01", Latest: "1.28.0"},
				},
			},
			"mysql": {
				Product: "mysql",
				Cycles: []versionCycle{
					{Cycle: "9.6", EOLDate: "2026-04-30", Latest: "9.6.0"},
					{Cycle: "8.4", EOLDate: "2032-04-30", Latest: "8.4.5"},
				},
			},
			"docker-engine": {
				Product: "docker-engine",
				Cycles: []versionCycle{
					{Cycle: "29", EOLDate: "2027-12-01", Latest: "29.10.2"},
				},
			},
		},
	})

	// misaka-be: nginx 1.24 (EOL 2025-06-24, 536 days ago), proxy port UFW-denied (non-exposed with note).
	// mysql: MySQL 9.6 (EOL 2026-04-30, 226 days ago), proxy port UFW-allowed (exposed -> must sort first!).
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.2",
			Firewall: &shared.HealthDockerFirewallFacts{
				Checked:            true,
				DaemonConfigRead:   true,
				IPTables:           &boolFalse,
				UserlandProxy:      &boolTrue,
				NATChecked4:        true,
				DockerUserChecked4: true,
			},
			Containers: []shared.HealthDockerContainer{
				{
					Name:       "misaka-be",
					Image:      "nginx:1.24.0",
					VersionEnv: map[string]string{"NGINX_VERSION": "1.24.0"},
					Ports:      []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Proto: "tcp"}},
				},
				{
					Name:       "mysql",
					Image:      "mysql:9.6.0",
					VersionEnv: map[string]string{"MYSQL_VERSION": "9.6.0"},
					Ports:      []shared.HealthDockerPort{{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}},
				},
			},
		},
		Exposure: &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules: []shared.HealthUFWRule{
				{RuleNumber: 1, To: "3306/tcp", Action: "ALLOW", Direction: "IN", From: "Anywhere", PortFrom: 3306, PortTo: 3306, Protos: []string{"tcp"}},
			},
		},
	}
	ctx := healthEvalContext{Now: now, VersionData: snap}

	res := evalAppEOL(facts, ctx)
	if res.Status != shared.HealthStatusFail || res.Severity != shared.HealthSeverityHigh {
		t.Fatalf("want fail/high, got %s/%s", res.Status, res.Severity)
	}
	// Actual must match pre-change output byte-for-byte.
	wantActual := "nginx（容器 misaka-be，当前 1.24.0，大版本 1.24，停止维护日期 2025-06-24）；MySQL（容器 mysql，当前 9.6.0，大版本 9.6，停止维护日期 2026-04-30，对外发布端口）。Docker 未直接写 iptables，UFW 已拒绝该端口的公网访问。Docker 未直接写 iptables，端口经 docker-proxy 受 UFW 约束；本机 UFW 允许任意来源（可能对外开放：#1 3306/tcp ALLOW IN Anywhere）"
	if res.Actual != wantActual {
		t.Fatalf("Actual changed:\ngot:  %s\nwant: %s", res.Actual, wantActual)
	}
	if res.Table == nil {
		t.Fatal("expected res.Table on app.eol fail")
	}
	wantCols := []string{"软件", "来源", "当前版本", "大版本", "停止维护", "暴露"}
	if len(res.Table.Columns) != len(wantCols) {
		t.Fatalf("got %d cols, want %d", len(res.Table.Columns), len(wantCols))
	}
	for i, w := range wantCols {
		if res.Table.Columns[i].Label != w {
			t.Fatalf("col %d = %q, want %q", i, res.Table.Columns[i].Label, w)
		}
	}
	if len(res.Table.Rows) != 2 {
		t.Fatalf("want 2 rows, got %d", len(res.Table.Rows))
	}
	// Exposed mysql must sort first, then non-exposed misaka-be.
	r0 := res.Table.Rows[0]
	if r0[0].Text != "MySQL" || r0[1].Text != "mysql" || r0[2].Text != "9.6.0" || r0[3].Text != "9.6" || r0[4].Text != "2026-04-30（已过 226 天）" || r0[4].Tone != shared.HealthTableToneDanger || r0[5].Text != "反代" || r0[5].Tone != shared.HealthTableToneWarn || r0[5].Title != "对外发布端口" {
		t.Fatalf("unexpected row 0: %+v", r0)
	}
	r1 := res.Table.Rows[1]
	if r1[0].Text != "nginx" || r1[1].Text != "misaka-be" || r1[4].Text != "2025-06-24（已过 536 天）" || r1[4].Tone != shared.HealthTableToneDanger || r1[5].Text != "否" || r1[5].Tone != shared.HealthTableToneMuted {
		t.Fatalf("unexpected row 1: %+v", r1)
	}
	if len(res.Table.Notes) != 2 || !strings.HasPrefix(res.Table.Notes[0], "mysql：") || !strings.HasPrefix(res.Table.Notes[1], "misaka-be：") {
		t.Fatalf("expected container-attributed notes, got %+v", res.Table.Notes)
	}

	// Pass branch must have Table == nil.
	passFacts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "29.10.2",
			Containers: []shared.HealthDockerContainer{
				{Name: "ok-nginx", Image: "nginx:1.28.0", VersionEnv: map[string]string{"NGINX_VERSION": "1.28.0"}},
			},
		},
	}
	passRes := evalAppEOL(passFacts, ctx)
	if passRes.Status != shared.HealthStatusPass || passRes.Table != nil {
		t.Fatalf("pass branch want pass with nil Table, got status=%s table=%+v", passRes.Status, passRes.Table)
	}

	// Unknown branch must have Table == nil.
	unkFacts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "mystery", Image: "nginx:99.0.0", VersionEnv: map[string]string{"NGINX_VERSION": "99.0.0"}},
			},
		},
	}
	unkRes := evalAppEOL(unkFacts, ctx)
	if unkRes.Status != shared.HealthStatusUnknown || unkRes.Table != nil {
		t.Fatalf("unknown branch want unknown with nil Table, got status=%s table=%+v", unkRes.Status, unkRes.Table)
	}
}

func TestEvalDockerStaleImage_TableSortingToneAndActualSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	t200 := now.Add(-200 * 24 * time.Hour)
	t640 := now.Add(-640 * 24 * time.Hour)

	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "redis", Image: "redis:6.2-alpine", ImageCreatedAt: &t200},
				{Name: "embyserver", Image: "amilys/embyserver:latest", ImageCreatedAt: &t640},
			},
		},
	}
	res := evalDockerStaleImage(facts, healthEvalContext{Now: now})
	if res.Status != shared.HealthStatusFail {
		t.Fatalf("want fail, got %s", res.Status)
	}
	wantActual := "redis（redis:6.2-alpine，200 天前构建）；embyserver（amilys/embyserver:latest，640 天前构建）"
	if res.Actual != wantActual {
		t.Fatalf("Actual changed:\ngot:  %s\nwant: %s", res.Actual, wantActual)
	}
	if res.Table == nil || len(res.Table.Rows) != 2 {
		t.Fatalf("expected 2-row table, got %+v", res.Table)
	}
	wantCols := []string{"容器", "镜像", "构建日期", "距今"}
	for i, w := range wantCols {
		if res.Table.Columns[i].Label != w {
			t.Fatalf("col %d = %q, want %q", i, res.Table.Columns[i].Label, w)
		}
	}
	// Sorted by days descending: embyserver (640 days, danger) first, redis (200 days, warn) second.
	if r0 := res.Table.Rows[0]; r0[0].Text != "embyserver" || r0[1].Text != "amilys/embyserver:latest" || r0[1].Title != "amilys/embyserver:latest" || r0[2].Text != t640.Format("2006-01-02") || r0[3].Text != "640 天" || r0[3].Tone != shared.HealthTableToneDanger {
		t.Fatalf("unexpected row 0: %+v", r0)
	}
	if r1 := res.Table.Rows[1]; r1[0].Text != "redis" || r1[3].Text != "200 天" || r1[3].Tone != shared.HealthTableToneWarn {
		t.Fatalf("unexpected row 1: %+v", r1)
	}

	// Pass & unknown have Table == nil.
	tFresh := now.Add(-10 * 24 * time.Hour)
	passRes := evalDockerStaleImage(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{{Name: "a", Image: "a:1", ImageCreatedAt: &tFresh}}}}, healthEvalContext{Now: now})
	if passRes.Status != shared.HealthStatusPass || passRes.Table != nil {
		t.Fatalf("stale pass want nil Table, got %+v", passRes)
	}
	unkRes := evalDockerStaleImage(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{{Name: "a", InspectError: "timeout"}}}}, healthEvalContext{Now: now})
	if unkRes.Status != shared.HealthStatusUnknown || unkRes.Table != nil {
		t.Fatalf("stale unknown want nil Table, got %+v", unkRes)
	}
}

func TestEvalDockerLatestTag_TableSortingAndActualSnapshot(t *testing.T) {
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "mui-web", Image: "mui-web:latest", ImageStore: "containerd", ImageSource: "build"},
				{Name: "ip", Image: "ip:latest", ImageStore: "containerd", ImageSource: "unknown"},
				{Name: "minio", Image: "minio/minio", ImageStore: "containerd", ImageSource: "pull"},
				{Name: "legacy-box", Image: "alpine:latest"},
			},
		},
	}
	res := evalDockerLatestTag(facts)
	if res.Status != shared.HealthStatusFail {
		t.Fatalf("want fail, got %s", res.Status)
	}
	wantActual := "mui-web（mui-web:latest）；ip（ip:latest）；minio（minio/minio）；legacy-box（alpine:latest）"
	if res.Actual != wantActual {
		t.Fatalf("Actual changed:\ngot:  %s\nwant: %s", res.Actual, wantActual)
	}
	if res.Table == nil || len(res.Table.Rows) != 4 {
		t.Fatalf("expected 4-row table, got %+v", res.Table)
	}
	wantCols := []string{"容器", "镜像", "标签问题", "镜像来源"}
	for i, w := range wantCols {
		if res.Table.Columns[i].Label != w {
			t.Fatalf("col %d = %q, want %q", i, res.Table.Columns[i].Label, w)
		}
	}
	// pull first (minio), then alphabetical by container name: ip, legacy-box, mui-web.
	wantOrder := []struct{ name, issue, src string }{
		{"minio", "未指定标签", "仓库拉取"},
		{"ip", "latest", "来源未知"},
		{"legacy-box", "latest", "—"},
		{"mui-web", "latest", "本地构建"},
	}
	for i, w := range wantOrder {
		r := res.Table.Rows[i]
		if r[0].Text != w.name || r[2].Text != w.issue || r[2].Tone != shared.HealthTableToneWarn || r[3].Text != w.src || r[3].Tone != shared.HealthTableToneMuted {
			t.Fatalf("row %d: got %+v, want %+v", i, r, w)
		}
	}

	passRes := evalDockerLatestTag(shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{{Name: "ok", Image: "nginx:1.27"}}}})
	if passRes.Status != shared.HealthStatusPass || passRes.Table != nil {
		t.Fatalf("latest_tag pass want nil Table, got %+v", passRes)
	}
}

func TestEvalAppUnmanaged_TableSortingDeletedFirstAndActualSnapshot(t *testing.T) {
	facts := shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			ListenersChecked: true,
			Listeners: []shared.HealthListenerProcess{
				{Path: "/usr/local/bin/edge-admin", Process: "edge-admin", Ports: []int{9001}, Owner: shared.ListenerOwnerNone},
				{Path: "/usr/local/bin/edge-api", Process: "edge-api", Ports: []int{9002, 9003}, Owner: shared.ListenerOwnerNone},
				{Path: "/usr/local/bin/rclone", Process: "rclone", Ports: []int{5572}, Owner: shared.ListenerOwnerNone, Deleted: true},
			},
		},
	}
	res := evalAppUnmanaged(facts)
	if res.Status != shared.HealthStatusFail {
		t.Fatalf("want fail, got %s", res.Status)
	}
	wantActual := "/usr/local/bin/edge-admin（进程 edge-admin，端口 9001）；/usr/local/bin/edge-api（进程 edge-api，端口 9002,9003）；/usr/local/bin/rclone（进程 rclone，端口 5572） [可执行文件已被删除，可能是被替换的程序]"
	if res.Actual != wantActual {
		t.Fatalf("Actual changed:\ngot:  %s\nwant: %s", res.Actual, wantActual)
	}
	if res.Table == nil || len(res.Table.Rows) != 3 {
		t.Fatalf("expected 3-row table, got %+v", res.Table)
	}
	wantCols := []string{"程序路径", "进程", "端口", "状态"}
	for i, w := range wantCols {
		if res.Table.Columns[i].Label != w {
			t.Fatalf("col %d = %q, want %q", i, res.Table.Columns[i].Label, w)
		}
	}
	// Deleted binary (rclone) sorted first.
	if r0 := res.Table.Rows[0]; r0[0].Text != "/usr/local/bin/rclone" || r0[1].Text != "rclone" || r0[2].Text != "5572" || r0[3].Text != "可执行文件已删除" || r0[3].Tone != shared.HealthTableToneDanger {
		t.Fatalf("unexpected row 0: %+v", r0)
	}
	if r1 := res.Table.Rows[1]; r1[0].Text != "/usr/local/bin/edge-admin" || r1[3].Text != "—" || r1[3].Tone != shared.HealthTableToneMuted {
		t.Fatalf("unexpected row 1: %+v", r1)
	}
	if r2 := res.Table.Rows[2]; r2[0].Text != "/usr/local/bin/edge-api" || r2[2].Text != "9002,9003" {
		t.Fatalf("unexpected row 2: %+v", r2)
	}

	passRes := evalAppUnmanaged(shared.HealthFacts{Apps: &shared.HealthAppsFacts{ListenersChecked: true}})
	if passRes.Status != shared.HealthStatusPass || passRes.Table != nil {
		t.Fatalf("unmanaged pass want nil Table, got %+v", passRes)
	}
	unkRes := evalAppUnmanaged(shared.HealthFacts{Apps: &shared.HealthAppsFacts{ListenersChecked: false}})
	if unkRes.Status != shared.HealthStatusUnknown || unkRes.Table != nil {
		t.Fatalf("unmanaged unknown want nil Table, got %+v", unkRes)
	}
}

func TestComputeHealthReportVersion_UnchangedByTableAndUnsupportedRows(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	rep := &storedHealthReport{
		ServerID:         "srv-1",
		ScannedAt:        now,
		AgentVersion:     "0.6.41",
		EnrollGeneration: 3,
	}
	base := shared.HealthCheckResult{
		ID:       "docker.stale_image",
		Status:   shared.HealthStatusFail,
		Severity: shared.HealthSeverityLow,
		Summary:  "发现 1 个容器使用的镜像构建时间超过 180 天",
		Actual:   "embyserver（amilys/embyserver:latest，640 天前构建）",
	}
	enriched := base
	tbl := newHealthTable(shared.HealthTableColumn{Label: "容器"})
	tbl.Add(shared.HealthTableCell{Text: "embyserver"})
	enriched.Table = tbl
	enriched.ImageUnsupportedRows = []shared.HealthImageUnsupportedRow{
		{Container: "mui-web", Image: "mui-web:latest", Kind: imageUnsupportedLocalBuild, Reason: "本地构建"},
	}
	enriched.ImageUnsupportedTotal = 12

	v1 := computeHealthReportVersion(rep, []shared.HealthCheckResult{base})
	v2 := computeHealthReportVersion(rep, []shared.HealthCheckResult{enriched})
	if v1 == "" || v1 != v2 {
		t.Fatalf("reportVersion changed when adding Table/ImageUnsupportedRows: %q vs %q", v1, v2)
	}
}
