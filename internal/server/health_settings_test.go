package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestHealthSettingsValidationCustomPortsResetAndSkipIndexRefresh(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	// 1. Default settings returned when not yet stored.
	code, body := healthAPICall(p, "GET", "/api/settings/health", nil)
	if code != 200 {
		t.Fatalf("get default settings: %d %s", code, body)
	}
	var got shared.HealthSettingsResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if !got.RefreshIndex || len(got.RiskyPorts) != 10 || len(got.DefaultRiskyPorts) != 10 {
		t.Fatalf("unexpected defaults: %+v", got)
	}

	// 2. Port validation: out of range, duplicate, empty name, > 32 runes, > 64 entries.
	tooMany := make([]shared.HealthRiskyPort, 65)
	for i := range tooMany {
		tooMany[i] = shared.HealthRiskyPort{Port: 10000 + i, Name: "svc"}
	}
	for _, bad := range []map[string]any{
		{"riskyPorts": []shared.HealthRiskyPort{{Port: 0, Name: "bad"}}},
		{"riskyPorts": []shared.HealthRiskyPort{{Port: 65536, Name: "bad"}}},
		{"riskyPorts": []shared.HealthRiskyPort{{Port: 3306, Name: "a"}, {Port: 3306, Name: "b"}}},
		{"riskyPorts": []shared.HealthRiskyPort{{Port: 3306, Name: "   "}}},
		{"riskyPorts": []shared.HealthRiskyPort{{Port: 3306, Name: strings.Repeat("服", 33)}}},
		{"riskyPorts": tooMany},
	} {
		if code, resp := healthAPICall(p, "PUT", "/api/settings/health", bad); code != 400 {
			t.Fatalf("bad settings %+v: want 400, got %d %s", bad, code, resp)
		}
	}

	// 3. Save custom ports (add 8123 ClickHouse + keep 2375 Docker API; remove 3306) and disable index refresh.
	code, body = healthAPICall(p, "PUT", "/api/settings/health", map[string]any{
		"refreshIndex": false,
		"riskyPorts": []shared.HealthRiskyPort{
			{Port: 8123, Name: "ClickHouse"},
			{Port: 2375, Name: "Docker API"},
		},
	})
	if code != 200 {
		t.Fatalf("save custom settings: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &got)
	if got.RefreshIndex || len(got.RiskyPorts) != 2 || got.RiskyPorts[0].Port != 2375 || got.RiskyPorts[1].Port != 8123 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}

	// 4. Verify queued health.scan job carries signed DesiredState with SkipIndexRefresh=true!
	srv := insertBatchTestServer(t, p, "srv-settings", "online", "0.6.37")
	agentToken := "settings-agent-token"
	if _, err := p.store.DB.Exec(`UPDATE mui_servers SET agent_hash=$1,agent_signs=1 WHERE id=$2`, Hash(agentToken), srv.ID); err != nil {
		t.Fatal(err)
	}
	code, body = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("queue scan: %d %s", code, body)
	}
	job, err := p.store.ClaimJob(srv.ID, true)
	if err != nil || job == nil {
		t.Fatalf("claim job: %+v %v", job, err)
	}
	if job.State.HealthScan == nil || !job.State.HealthScan.SkipIndexRefresh {
		t.Fatalf("expected SkipIndexRefresh=true in claimed job state, got %+v", job.State)
	}
	pub, err := p.store.EnsurePanelSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	rawState, _ := json.Marshal(job.State)
	if err := shared.VerifyDesiredStateRaw(pub, rawState); err != nil {
		t.Fatalf("health.scan DesiredState signature invalid: %v", err)
	}
	_ = p.store.FinishJob(job.ID, "success", "")

	// 5. Verify custom port 8123 is flagged (high), removed 3306 is ignored, and 2375 keeps critical special risk!
	facts := cleanPhaseCFacts(now)
	facts.Exposure.UFWStatus = "inactive"
	facts.Exposure.Listeners = []shared.IDSListenPort{
		{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "mysqld"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 8123, Process: "clickhouse"},
	}
	facts.Patches.IndexRefreshDisabled = true
	uploadHealthFactsForServer(t, p, srv.ID, agentToken, facts, now, "30000000000000000000000000000001")

	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	var rep shared.ServerHealthReport
	_ = json.Unmarshal([]byte(body), &rep)
	for _, c := range rep.Checks {
		if c.ID == "net.risky_service" {
			if c.Status != shared.HealthStatusFail || c.Severity != shared.HealthSeverityHigh {
				t.Fatalf("expected custom 8123 high fail, got %+v", c)
			}
			if !strings.Contains(c.Summary, "ClickHouse (8123)") || strings.Contains(c.Summary, "3306") {
				t.Fatalf("expected only ClickHouse (8123) in summary, got %q", c.Summary)
			}
		}
		if c.ID == "patch.index" {
			if c.Status != shared.HealthStatusPass {
				t.Fatalf("fresh index should still pass even when refresh disabled, got %+v", c)
			}
			if !strings.Contains(c.Actual, "已在设置中关闭刷新软件源，结果基于服务器现有索引") {
				t.Fatalf("expected disabled refresh note in patch.index Actual, got %q", c.Actual)
			}
		}
	}

	// Port 2375 keeps critical severity & special Docker warning even with custom name.
	facts.Exposure.Listeners = []shared.IDSListenPort{
		{Proto: "tcp", Address: "0.0.0.0", Port: 2375, Process: "dockerd"},
	}
	uploadHealthFactsForServer(t, p, srv.ID, agentToken, facts, now.Add(time.Minute), "30000000000000000000000000000002")
	code, body = healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	_ = json.Unmarshal([]byte(body), &rep)
	for _, c := range rep.Checks {
		if c.ID == "net.risky_service" {
			if c.Severity != shared.HealthSeverityCritical || !strings.Contains(c.Risk, "Docker API（2375）") {
				t.Fatalf("port 2375 lost critical severity or special prompt: %+v", c)
			}
		}
	}

	// 6. Reset risky ports to default & re-enable refreshIndex.
	code, body = healthAPICall(p, "PUT", "/api/settings/health", map[string]any{
		"refreshIndex":    true,
		"resetRiskyPorts": true,
	})
	if code != 200 {
		t.Fatalf("reset settings: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &got)
	if !got.RefreshIndex || len(got.RiskyPorts) != 10 {
		t.Fatalf("expected restored defaults, got %+v", got)
	}

	// Queuing scan with refreshIndex=true omits HealthScan option while remaining validly signed.
	code, _ = healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/scan", nil)
	if code != 202 {
		t.Fatalf("queue scan2: %d", code)
	}
	job2, err := p.store.ClaimJob(srv.ID, true)
	if err != nil || job2 == nil {
		t.Fatalf("claim job2: %v", err)
	}
	if job2.State.HealthScan != nil {
		t.Fatalf("expected HealthScan=nil when refreshIndex=true, got %+v", job2.State.HealthScan)
	}
	rawState2, _ := json.Marshal(job2.State)
	if err := shared.VerifyDesiredStateRaw(pub, rawState2); err != nil {
		t.Fatalf("signed scan2 invalid: %v", err)
	}
}
