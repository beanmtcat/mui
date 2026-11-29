package server

import (
	"fmt"
	"math"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestPingTasksValidationAndMaxLimit(t *testing.T) {
	p := newTestMui(t)
	for _, bad := range []string{
		"",
		"1.1.1.1",
		"127.0.0.1:80",
		"[::1]:443",
		"10.0.0.1:443",
		"172.16.0.1:80",
		"192.168.1.1:80",
		"100.64.0.1:443",
		"169.254.169.254:80",
		"localhost:443",
		"svc.local:443",
	} {
		if code, _, _ := p.do("POST", "/api/ping-tasks", map[string]any{
			"name":   "bad",
			"target": bad,
		}, nil); code != 400 {
			t.Fatalf("expected target %q to be rejected with 400, got %d", bad, code)
		}
	}

	var firstID string
	for i := 0; i < 32; i++ {
		code, out, _ := p.do("POST", "/api/ping-tasks", map[string]any{
			"name":            fmt.Sprintf("task-%02d", i),
			"target":          fmt.Sprintf("example-%d.com:443", i),
			"intervalSeconds": 60,
		}, nil)
		if code != 201 {
			t.Fatalf("create task %d: %d %v", i, code, out)
		}
		if i == 0 {
			firstID = out["id"].(string)
		}
	}
	if code, _, _ := p.do("POST", "/api/ping-tasks", map[string]any{
		"name":   "task-33",
		"target": "1.1.1.1:443",
	}, nil); code != 400 {
		t.Fatalf("expected 33rd ping task to be rejected with 400, got %d", code)
	}
	if code, out, _ := p.do("PATCH", "/api/ping-tasks/"+firstID, map[string]any{
		"name":            "Updated-Task",
		"intervalSeconds": 120,
	}, nil); code != 200 || out["name"] != "Updated-Task" {
		t.Fatalf("PATCH ping task failed: %d %v", code, out)
	}
	if code, _, _ := p.do("DELETE", "/api/ping-tasks/"+firstID, nil, nil); code != 200 {
		t.Fatalf("DELETE ping task failed: %d", code)
	}
}

func TestPingBatchIngestAndPublicLossCompat(t *testing.T) {
	p := newTestMui(t)
	sID, _, sHeaders := enrollMonitorTestServer(t, p, "ping-batch-1")

	// Mark server public so we can verify public_status_ping loss computation end-to-end.
	srv, err := p.app.Store.Server(sID)
	if err != nil {
		t.Fatalf("load server: %v", err)
	}
	srv.PublicVisible = true
	if err := p.app.Store.PutServer(srv); err != nil {
		t.Fatalf("save public server: %v", err)
	}

	code, taskOut, _ := p.do("POST", "/api/ping-tasks", map[string]any{
		"name":            "CF-1.1.1.1",
		"target":          "1.1.1.1:443",
		"intervalSeconds": 30,
	}, nil)
	if code != 201 {
		t.Fatalf("create ping task: %d %v", code, taskOut)
	}
	taskID := taskOut["id"].(string)

	baseMinute := time.Now().UTC().Truncate(time.Minute).Add(-5 * time.Minute)
	panelClock := baseMinute
	p.app.monitorNow = func() time.Time { return panelClock }

	sendPings := func(at time.Time, pings ...shared.PingResult) {
		t.Helper()
		panelClock = at
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			Sample: shared.MonitorSample{At: at, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings:  pings,
		}, sHeaders)
		if code != 200 {
			t.Fatalf("POST /agent/monitor: %d %v", code, out)
		}
	}

	// 1. New Agent reports two 5-probe bursts in the same minute:
	//    {ms:120, sent:5, lost:1} + {ms:100, sent:5, lost:0}
	//    => sent=10, lost=1, avg=round((120*4 + 100*5)/9)=109, public loss=10.
	m1 := baseMinute
	sendPings(m1.Add(5*time.Second), shared.PingResult{TaskID: taskID, At: m1, Ms: 120, Sent: 5, Lost: 1})
	sendPings(m1.Add(35*time.Second), shared.PingResult{TaskID: taskID, At: m1, Ms: 100, Sent: 5, Lost: 0})

	// 2. Legacy Agent reports two single-sample pings in minute 2: {ms:80}, {ms:80}.
	m2 := baseMinute.Add(time.Minute)
	sendPings(m2.Add(5*time.Second), shared.PingResult{TaskID: taskID, At: m2, Ms: 80})
	sendPings(m2.Add(35*time.Second), shared.PingResult{TaskID: taskID, At: m2, Ms: 80})

	// 3. Invalid/clamped batch inputs in minute 3:
	//    {ms:50, sent:999, lost:-3} -> clamped to sent=20, lost=0 (ok=20, okSum=1000)
	//    {ms:-1, sent:5, lost:2}    -> ms<0 forces lost=5 (sent=5, lost=5, ok=0)
	//    Total in m3: sent=25, lost=5, avg=50, loss=20.
	m3 := baseMinute.Add(2 * time.Minute)
	sendPings(m3.Add(5*time.Second),
		shared.PingResult{TaskID: taskID, At: m3, Ms: 50, Sent: 999, Lost: -3},
		shared.PingResult{TaskID: taskID, At: m3, Ms: -1, Sent: 5, Lost: 2},
	)

	// 4. Mixed new + legacy format in minute 4:
	//    {ms:120, sent:5, lost:1} (ok=4, sum=480) + {ms:80} (sent=1, lost=0, ok=1, sum=80)
	//    Total in m4: sent=6, lost=1, avg=round(560/5)=112.
	m4 := baseMinute.Add(3 * time.Minute)
	sendPings(m4.Add(5*time.Second),
		shared.PingResult{TaskID: taskID, At: m4, Ms: 120, Sent: 5, Lost: 1},
		shared.PingResult{TaskID: taskID, At: m4, Ms: 80},
	)

	// Flush all 4 minutes to mui_ping_minutes.
	p.app.FlushMonitorBuckets(baseMinute.Add(5 * time.Minute))

	rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, baseMinute.UnixMilli())
	if err != nil {
		t.Fatalf("RecentPingMinuteRows: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("expected 4 minute rows, got %d: %+v", len(rows), rows)
	}

	wantAvg1 := int(math.Round(float64(120*4+100*5) / 9.0))
	checks := []struct {
		name string
		row  PingTaskMinuteRow
		sent int
		lost int
		avg  int
	}{
		{"new-agent-2-bursts", rows[0], 10, 1, wantAvg1},
		{"legacy-agent-2-pings", rows[1], 2, 0, 80},
		{"invalid-clamped-inputs", rows[2], 25, 5, 50},
		{"mixed-new-and-legacy", rows[3], 6, 1, 112},
	}
	for _, tc := range checks {
		if tc.row.Sent != tc.sent || tc.row.Lost != tc.lost || tc.row.MsAvg != tc.avg {
			t.Fatalf("%s: got sent=%d lost=%d avg=%d; want sent=%d lost=%d avg=%d",
				tc.name, tc.row.Sent, tc.row.Lost, tc.row.MsAvg, tc.sent, tc.lost, tc.avg)
		}
	}

	// Verify public status ping summary computes exact loss percentages (10% for m1, 0% for m2, 20% for m3).
	srv, err = p.app.Store.Server(sID)
	if err != nil {
		t.Fatalf("load server: %v", err)
	}
	summary, err := p.app.buildPublicPingSummary([]shared.Server{srv}, baseMinute.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("buildPublicPingSummary: %v", err)
	}
	buckets := summary.buckets[sID]
	if len(buckets) != 4 {
		t.Fatalf("expected 4 public buckets, got %d: %+v", len(buckets), buckets)
	}
	if buckets[0].Loss != 10 || buckets[0].Ms != wantAvg1 {
		t.Fatalf("m1 public bucket = %+v, want loss=10 ms=%d", buckets[0], wantAvg1)
	}
	if buckets[1].Loss != 0 || buckets[1].Ms != 80 {
		t.Fatalf("m2 public bucket = %+v, want loss=0 ms=80", buckets[1])
	}
	if buckets[2].Loss != 20 || buckets[2].Ms != 50 {
		t.Fatalf("m3 public bucket = %+v, want loss=20 ms=50", buckets[2])
	}
	wantLoss4 := math.Round(1000.0/6.0) / 10.0 // 16.7
	if buckets[3].Loss != wantLoss4 || buckets[3].Ms != 112 {
		t.Fatalf("m4 public bucket = %+v, want loss=%v ms=112", buckets[3], wantLoss4)
	}
}
