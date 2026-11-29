package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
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

func TestPingMeasuredTimeBucketingClockSkewAndMerge(t *testing.T) {
	setup := func(t *testing.T) (*testMui, string, string, map[string]string, string, shared.Server) {
		t.Helper()
		p := newTestMui(t)
		sID, sTok, sHeaders := enrollMonitorTestServer(t, p, "ping-rel-1")
		srv, err := p.app.Store.Server(sID)
		if err != nil {
			t.Fatalf("load server: %v", err)
		}
		srv.PublicVisible = true
		if err := p.app.Store.PutServer(srv); err != nil {
			t.Fatalf("save server: %v", err)
		}
		code, taskOut, _ := p.do("POST", "/api/ping-tasks", map[string]any{
			"name":            "ZJ-CU",
			"target":          "1.1.1.1:443",
			"intervalSeconds": 60,
		}, nil)
		if code != 201 {
			t.Fatalf("create ping task: %d %v", code, taskOut)
		}
		return p, sID, sTok, sHeaders, taskOut["id"].(string), srv
	}

	t.Run("late ping with SentAt writes to measurement minute 2 minutes earlier", func(t *testing.T) {
		p, sID, _, sHeaders, taskID, _ := setup(t)
		serverNow := time.Date(2026, 11, 29, 4, 10, 15, 0, time.UTC)
		p.app.monitorNow = func() time.Time { return serverNow }

		// Measured at 04:08:10, delivered at 04:10:15 (2m05s late).
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: serverNow,
			Sample: shared.MonitorSample{At: serverNow, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: serverNow.Add(-2*time.Minute - 5*time.Second), Ms: 185, Sent: 5, Lost: 1},
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("POST /agent/monitor: %d %v", code, out)
		}

		wantMinute := time.Date(2026, 11, 29, 4, 8, 0, 0, time.UTC).UnixMilli()
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, wantMinute-60_000)
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("expected 1 DB row written directly for late minute, got %d: %+v", len(rows), rows)
		}
		if rows[0].AtMs != wantMinute || rows[0].Sent != 5 || rows[0].Lost != 1 || rows[0].MsAvg != 185 {
			t.Fatalf("unexpected late row: %+v (want atMs=%d sent=5 lost=1 avg=185)", rows[0], wantMinute)
		}
	})

	t.Run("agent clock 1 hour fast still buckets by relative age", func(t *testing.T) {
		p, sID, _, sHeaders, taskID, _ := setup(t)
		serverNow := time.Date(2026, 11, 29, 4, 10, 10, 0, time.UTC)
		p.app.monitorNow = func() time.Time { return serverNow }

		// Agent clock is +1 hour ahead; SentAt - At = 20s => serverNow - 20s = 04:09:50 => minute 04:09.
		agentSentAt := serverNow.Add(time.Hour)
		agentMeasuredAt := agentSentAt.Add(-20 * time.Second)
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: agentSentAt,
			Sample: shared.MonitorSample{At: agentSentAt, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: agentMeasuredAt, Ms: 240, Sent: 5, Lost: 0},
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("POST /agent/monitor: %d %v", code, out)
		}

		wantMinute := time.Date(2026, 11, 29, 4, 9, 0, 0, time.UTC).UnixMilli()
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, wantMinute-60_000)
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 1 || rows[0].AtMs != wantMinute || rows[0].MsAvg != 240 || rows[0].Sent != 5 {
			t.Fatalf("expected row in 04:09 (%d), got %+v", wantMinute, rows)
		}
	})

	t.Run("late and current minute pings in one request route independently without clobbering accumulator", func(t *testing.T) {
		p, sID, _, sHeaders, taskID, _ := setup(t)
		serverNow := time.Date(2026, 11, 29, 4, 10, 20, 0, time.UTC)
		p.app.monitorNow = func() time.Time { return serverNow }

		// Pre-populate current minute accumulator (04:10) with an earlier ping.
		code, _, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: serverNow.Add(-10 * time.Second),
			Sample: shared.MonitorSample{At: serverNow, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: serverNow.Add(-12 * time.Second), Ms: 100, Sent: 5, Lost: 0},
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("seed current minute: %d", code)
		}

		// Send one request containing:
		// - a 3-minute-late ping (04:07)
		// - a current-minute ping (04:10)
		// - a negative-age ping (clamped to current minute 04:10)
		// - a stale ping older than 30 minutes (dropped & counted)
		staleBefore := p.app.monitorStalePings.Load()
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: serverNow,
			Sample: shared.MonitorSample{At: serverNow, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: serverNow.Add(-3 * time.Minute), Ms: 260, Sent: 5, Lost: 2},
				{TaskID: taskID, At: serverNow.Add(-2 * time.Second), Ms: 120, Sent: 5, Lost: 0},
				{TaskID: taskID, At: serverNow.Add(5 * time.Second), Ms: 140, Sent: 5, Lost: 0},
				{TaskID: taskID, At: serverNow.Add(-31 * time.Minute), Ms: 999, Sent: 5, Lost: 0},
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("mixed request: %d %v", code, out)
		}
		if gotStale := p.app.monitorStalePings.Load() - staleBefore; gotStale != 1 {
			t.Fatalf("expected 1 stale ping dropped, got %d", gotStale)
		}

		// DB should immediately contain 04:07 only (04:10 remains in pingAccums).
		m07 := time.Date(2026, 11, 29, 4, 7, 0, 0, time.UTC).UnixMilli()
		m10 := time.Date(2026, 11, 29, 4, 10, 0, 0, time.UTC).UnixMilli()
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m07-60_000)
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 1 || rows[0].AtMs != m07 || rows[0].Sent != 5 || rows[0].Lost != 2 || rows[0].MsAvg != 260 {
			t.Fatalf("expected only 04:07 in DB before flush, got %+v", rows)
		}

		// Current accumulator for 04:10 must hold all 3 current-minute bursts (sent=15, avg=120).
		p.app.pingAccumMu.Lock()
		acc := p.app.pingAccums[taskID+"\x00"+sID]
		if acc == nil || acc.minuteMs != m10 || acc.sent != 15 || acc.lost != 0 || acc.avg() != 120 {
			p.app.pingAccumMu.Unlock()
			t.Fatalf("unexpected current-minute accumulator: %+v", acc)
		}
		p.app.pingAccumMu.Unlock()
	})

	t.Run("legacy agent without SentAt falls back to arrival minute", func(t *testing.T) {
		p, sID, _, sHeaders, taskID, _ := setup(t)
		serverNow := time.Date(2026, 11, 29, 4, 10, 20, 0, time.UTC)
		p.app.monitorNow = func() time.Time { return serverNow }

		// No SentAt: even though PingResult.At is 2 minutes old, legacy behavior uses arrival minute (04:10).
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			Sample: shared.MonitorSample{At: serverNow, CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: serverNow.Add(-2 * time.Minute), Ms: 77, Sent: 5, Lost: 0},
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("legacy request: %d %v", code, out)
		}
		p.app.FlushMonitorBuckets(serverNow.Add(time.Minute))

		m10 := time.Date(2026, 11, 29, 4, 10, 0, 0, time.UTC).UnixMilli()
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m10-5*60_000)
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 1 || rows[0].AtMs != m10 || rows[0].MsAvg != 77 {
			t.Fatalf("expected legacy ping in arrival minute 04:10 (%d), got %+v", m10, rows)
		}
	})

	t.Run("late ping hitting unflushed accumulator merges into accumulator with single DB write", func(t *testing.T) {
		p, sID, _, sHeaders, taskID, _ := setup(t)
		m09 := time.Date(2026, 11, 29, 4, 9, 0, 0, time.UTC)
		m10 := time.Date(2026, 11, 29, 4, 10, 0, 0, time.UTC)

		// 1. At 04:09:10, ingest a burst into in-memory accumulator for 04:09 (not flushed yet).
		p.app.monitorNow = func() time.Time { return m09.Add(10 * time.Second) }
		code, _, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: m09.Add(10 * time.Second),
			Sample: shared.MonitorSample{At: m09.Add(10 * time.Second), CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: m09.Add(5 * time.Second), Ms: 100, Sent: 5, Lost: 1}, // ok=4, sum=400
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("seed 04:09: %d", code)
		}

		// 2. At 04:10:04 (before FlushMonitorBuckets ran), a late 04:09 burst arrives alongside a 04:10 burst.
		// Pass 1 merges the late 04:09 burst into the unflushed 04:09 accumulator, so 04:09 is written ONCE.
		upsertsBefore := p.app.Store.pingMinuteUpserts.Load()
		p.app.monitorNow = func() time.Time { return m10.Add(4 * time.Second) }
		code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
			SentAt: m10.Add(4 * time.Second),
			Sample: shared.MonitorSample{At: m10.Add(4 * time.Second), CPU: 10, RAMUsed: 100, RAMTotal: 1000},
			Pings: []shared.PingResult{
				{TaskID: taskID, At: m10.Add(1 * time.Second), Ms: 150, Sent: 5, Lost: 0},
				{TaskID: taskID, At: m09.Add(55 * time.Second), Ms: 200, Sent: 5, Lost: 0}, // ok=5, sum=1000
			},
		}, sHeaders)
		if code != 200 {
			t.Fatalf("late + current at 04:10: %d %v", code, out)
		}

		if upserts := p.app.Store.pingMinuteUpserts.Load() - upsertsBefore; upserts != 1 {
			t.Fatalf("expected exactly 1 DB upsert for merged unflushed accumulator 04:09, got %d", upserts)
		}
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m09.UnixMilli())
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		// Combined 04:09: sent=10, lost=1, ok=9, avg=round((400+1000)/9)=156.
		wantAvg := int(math.Round(1400.0 / 9.0))
		if len(rows) != 1 || rows[0].AtMs != m09.UnixMilli() || rows[0].Sent != 10 || rows[0].Lost != 1 || rows[0].MsAvg != wantAvg {
			t.Fatalf("unexpected merged 04:09 row: %+v (want sent=10 lost=1 avg=%d)", rows, wantAvg)
		}
	})

	t.Run("public summary and records merge DB row and live memory accumulator for same minute", func(t *testing.T) {
		p, sID, _, _, taskID, srv := setup(t)
		m10 := time.Date(2026, 11, 29, 4, 10, 0, 0, time.UTC)
		now := m10.Add(30 * time.Second)
		p.app.monitorNow = func() time.Time { return now }

		// Persisted DB row for (taskID, sID, 04:10): sent=5, lost=1 (ok=4), msAvg=100.
		if err := p.app.Store.UpsertPingMinute(taskID, sID, m10.UnixMilli(), 100, 110, 5, 1); err != nil {
			t.Fatalf("UpsertPingMinute: %v", err)
		}
		// Live in-memory accumulator for the exact same minute: sent=5, lost=3 (ok=2), msAvg=250.
		acc := &pingMinuteAccum{taskID: taskID, serverID: sID, minuteMs: m10.UnixMilli()}
		acc.addBatch(250, 5, 3)
		p.app.pingAccumMu.Lock()
		p.app.pingAccums[taskID+"\x00"+sID] = acc
		p.app.pingAccumMu.Unlock()

		// Combined: sent=10, lost=4 (loss=40.0%), ok=6, weighted avg=round((100*4 + 250*2)/6)=150.
		summary, err := p.app.buildPublicPingSummary([]shared.Server{srv}, now)
		if err != nil {
			t.Fatalf("buildPublicPingSummary: %v", err)
		}
		buckets := summary.buckets[sID]
		if len(buckets) != 1 || buckets[0].Ms != 150 || buckets[0].Loss != 40 {
			t.Fatalf("expected merged public bucket ms=150 loss=40, got %+v", buckets)
		}
		lines := summary.lines[sID]
		if len(lines) != 1 || len(lines[0].Buckets) != 1 || lines[0].Buckets[0].Ms != 150 || lines[0].Buckets[0].Loss != 40 {
			t.Fatalf("expected merged public line bucket ms=150 loss=40, got %+v", lines)
		}

		// Admin pingTaskRecords endpoint should also merge both rather than skipping live data.
		req := httptest.NewRequest(http.MethodGet, "/api/ping-tasks/"+taskID+"/records?serverId="+sID+"&range=1h", nil)
		req.AddCookie(p.cookie)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		rec := httptest.NewRecorder()
		p.handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("GET ping records: %d %s", rec.Code, rec.Body.String())
		}
		var recs []PingMinuteRecord
		if err := json.Unmarshal(rec.Body.Bytes(), &recs); err != nil {
			t.Fatalf("decode records: %v", err)
		}
		if len(recs) != 1 || recs[0].Sent != 10 || recs[0].Lost != 4 || recs[0].MsAvg != 150 || recs[0].MsMax != 250 {
			t.Fatalf("expected merged admin record sent=10 lost=4 avg=150 max=250, got %+v", recs)
		}
	})
}

func TestPingSimulationsAlternating502AndJittered60sBurst(t *testing.T) {
	t.Run("5 minutes with alternating 502 failures has zero missing minutes", func(t *testing.T) {
		p := newTestMui(t)
		sID, sToken, _ := enrollMonitorTestServer(t, p, "sim-502")

		taskIDs := make([]string, 3)
		for i := range taskIDs {
			code, out, _ := p.do("POST", "/api/ping-tasks", map[string]any{
				"name":            fmt.Sprintf("Line-%d", i+1),
				"target":          fmt.Sprintf("1.1.1.%d:443", i+1),
				"intervalSeconds": 60,
			}, nil)
			if code != 201 {
				t.Fatalf("create task %d: %d %v", i, code, out)
			}
			taskIDs[i] = out["id"].(string)
		}

		// Wrap real panel handler with a fault injector that fails every odd POST /agent/monitor with 502.
		attempt := 0
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/monitor" {
				attempt++
				if attempt%2 == 1 {
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte("simulated 502"))
					return
				}
			}
			p.handler.ServeHTTP(w, r)
		}))
		defer ts.Close()

		base := time.Date(2026, 11, 29, 4, 0, 0, 0, time.UTC)
		panelClock := base
		p.app.monitorNow = func() time.Time { return panelClock }

		// Simulate Agent queue (drain + requeue-at-front on non-2xx) across 5 minutes,
		// probing all 3 tasks once per minute at :45s: the first report at :50s fails with 502
		// and requeues, then the retry at +30s (:20s of the NEXT minute) succeeds with 200.
		var pending []shared.PingResult
		for min := 0; min < 5; min++ {
			probeAt := base.Add(time.Duration(min)*time.Minute + 45*time.Second)
			for i, tid := range taskIDs {
				pending = append(pending, shared.PingResult{
					TaskID: tid,
					At:     probeAt,
					Ms:     210 + min*5 + i,
					Sent:   5,
					Lost:   0,
				})
			}
			// First attempt at :50s gets 502 (requeues); second attempt at +30s (next minute :20s) gets 200.
			for _, offset := range []time.Duration{50 * time.Second, 80 * time.Second} {
				panelClock = base.Add(time.Duration(min)*time.Minute + offset)
				batch := append([]shared.PingResult(nil), pending...)
				pending = pending[:0]
				payload, err := json.Marshal(shared.MonitorRequest{
					SentAt: panelClock,
					Sample: shared.MonitorSample{At: panelClock, CPU: 15, RAMUsed: 100, RAMTotal: 1000},
					Pings:  batch,
				})
				if err != nil {
					t.Fatal(err)
				}
				req, err := http.NewRequest(http.MethodPost, ts.URL+"/agent/monitor", bytes.NewReader(payload))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Server-ID", sID)
				req.Header.Set("Authorization", "Bearer "+sToken)
				signAgentRequest(t, req, sToken, payload)
				resp, err := ts.Client().Do(req)
				if err != nil {
					t.Fatalf("POST /agent/monitor: %v", err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					// Requeue at front on transient failure.
					pending = append(batch, pending...)
				}
			}
		}

		p.app.FlushMonitorBuckets(base.Add(6 * time.Minute))

		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, base.UnixMilli())
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 15 {
			t.Fatalf("expected 3 tasks × 5 minutes = 15 rows with zero gaps, got %d: %+v", len(rows), rows)
		}
		byKey := map[string]PingTaskMinuteRow{}
		for _, r := range rows {
			byKey[fmt.Sprintf("%s@%d", r.TaskID, r.AtMs)] = r
		}
		for _, tid := range taskIDs {
			for min := 0; min < 5; min++ {
				atMs := base.Add(time.Duration(min) * time.Minute).UnixMilli()
				r, ok := byKey[fmt.Sprintf("%s@%d", tid, atMs)]
				if !ok {
					t.Fatalf("missing minute %d for task %s", min, tid)
				}
				if r.Sent != 5 || r.Lost != 0 {
					t.Fatalf("minute %d task %s: got sent=%d lost=%d, want sent=5 lost=0", min, tid, r.Sent, r.Lost)
				}
			}
		}
	})

	t.Run("10 minutes of 60s task with random 0.5-5.8s probe duration yields exactly 1 burst per minute", func(t *testing.T) {
		p := newTestMui(t)
		sID, _, sHeaders := enrollMonitorTestServer(t, p, "sim-jitter")

		code, taskOut, _ := p.do("POST", "/api/ping-tasks", map[string]any{
			"name":            "TELUS-ZJ",
			"target":          "1.1.1.1:443",
			"intervalSeconds": 60,
		}, nil)
		if code != 201 {
			t.Fatalf("create task: %d %v", code, taskOut)
		}
		taskID := taskOut["id"].(string)

		// Anchor ticker at :57.5s so probe completion (at +0.5s..+5.8s) constantly crosses
		// the minute boundary into the NEXT minute, plus up to 5s monitor report delay.
		rng := rand.New(rand.NewSource(20261129))
		startAnchor := time.Date(2026, 11, 29, 4, 0, 57, 500_000_000, time.UTC)
		panelClock := startAnchor
		p.app.monitorNow = func() time.Time { return panelClock }

		for min := 0; min < 10; min++ {
			startedAt := startAnchor.Add(time.Duration(min) * time.Minute)
			// Random burst duration in [500ms, 5800ms].
			probeDur := time.Duration(500+rng.Intn(5301)) * time.Millisecond
			// Random monitor POST delay in [0ms, 5000ms] after burst finishes.
			reportDelay := time.Duration(rng.Intn(5001)) * time.Millisecond
			sentAt := startedAt.Add(probeDur + reportDelay)

			panelClock = sentAt
			code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
				SentAt: sentAt,
				Sample: shared.MonitorSample{At: sentAt, CPU: 12, RAMUsed: 100, RAMTotal: 1000},
				Pings: []shared.PingResult{
					{TaskID: taskID, At: startedAt, Ms: 245, Sent: 5, Lost: 0},
				},
			}, sHeaders)
			if code != 200 {
				t.Fatalf("minute %d POST /agent/monitor: %d %v", min, code, out)
			}
		}

		p.app.FlushMonitorBuckets(startAnchor.Add(12 * time.Minute))

		baseMinute := time.Date(2026, 11, 29, 4, 0, 0, 0, time.UTC)
		rows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, baseMinute.UnixMilli())
		if err != nil {
			t.Fatalf("RecentPingMinuteRows: %v", err)
		}
		if len(rows) != 10 {
			t.Fatalf("expected 10 consecutive minute rows, got %d: %+v", len(rows), rows)
		}
		for min := 0; min < 10; min++ {
			wantAtMs := baseMinute.Add(time.Duration(min) * time.Minute).UnixMilli()
			if rows[min].AtMs != wantAtMs {
				t.Fatalf("row[%d] atMs=%d (%v), want %d (%v)",
					min, rows[min].AtMs, time.UnixMilli(rows[min].AtMs).UTC(),
					wantAtMs, time.UnixMilli(wantAtMs).UTC())
			}
			if rows[min].Sent != 5 {
				t.Fatalf("row[%d] minute %d: got sent=%d (double-bucketed or missing), want exactly 5", min, min, rows[min].Sent)
			}
		}
	})
}

func TestFlushAllMonitorBucketsOnShutdownAndRestartMerge(t *testing.T) {
	p := newTestMui(t)
	sID, _, sHeaders := enrollMonitorTestServer(t, p, "shutdown-flush")

	code, taskOut, _ := p.do("POST", "/api/ping-tasks", map[string]any{
		"name":            "ZJ-CT",
		"target":          "1.1.1.1:443",
		"intervalSeconds": 30,
	}, nil)
	if code != 201 {
		t.Fatalf("create ping task: %d %v", code, taskOut)
	}
	taskID := taskOut["id"].(string)

	m := time.Date(2026, 11, 29, 7, 46, 0, 0, time.UTC)
	t1 := m.Add(10 * time.Second)
	p.app.monitorNow = func() time.Time { return t1 }

	code, out, _ := p.do("POST", "/agent/monitor", shared.MonitorRequest{
		SentAt: t1,
		Sample: shared.MonitorSample{At: t1, CPU: 25, RAMUsed: 200, RAMTotal: 1000},
		Pings: []shared.PingResult{
			{TaskID: taskID, At: t1.Add(-2 * time.Second), Ms: 180, Sent: 5, Lost: 1}, // ok=4, sum=720
		},
	}, sHeaders)
	if code != 200 {
		t.Fatalf("POST /agent/monitor (pre-shutdown): %d %v", code, out)
	}

	// Regular periodic flush does not persist the in-progress minute.
	p.app.FlushMonitorBuckets(t1)
	beforeRows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m.UnixMilli())
	if err != nil {
		t.Fatalf("RecentPingMinuteRows before shutdown flush: %v", err)
	}
	if len(beforeRows) != 0 {
		t.Fatalf("expected 0 DB rows before shutdown flush, got %+v", beforeRows)
	}

	// Graceful shutdown flush persists BOTH current-minute sample and ping accumulators.
	p.app.FlushAllMonitorBuckets()

	pingRows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m.UnixMilli())
	if err != nil {
		t.Fatalf("RecentPingMinuteRows after shutdown flush: %v", err)
	}
	if len(pingRows) != 1 || pingRows[0].AtMs != m.UnixMilli() || pingRows[0].Sent != 5 || pingRows[0].Lost != 1 || pingRows[0].MsAvg != 180 {
		t.Fatalf("unexpected flushed ping row: %+v", pingRows)
	}
	monRecs, err := p.app.Store.MonitorRecords(sID, "1h", m.Add(time.Minute), 100)
	if err != nil {
		t.Fatalf("MonitorRecords after shutdown flush: %v", err)
	}
	if len(monRecs) != 1 || !monRecs[0].At.Equal(m) || monRecs[0].CPU != 25 {
		t.Fatalf("unexpected flushed monitor record: %+v", monRecs)
	}

	// After restart within the same minute, a second burst merges cleanly via UpsertPingMinute.
	t2 := m.Add(40 * time.Second)
	p.app.monitorNow = func() time.Time { return t2 }
	code, out, _ = p.do("POST", "/agent/monitor", shared.MonitorRequest{
		SentAt: t2,
		Sample: shared.MonitorSample{At: t2, CPU: 30, RAMUsed: 250, RAMTotal: 1000},
		Pings: []shared.PingResult{
			{TaskID: taskID, At: t2.Add(-2 * time.Second), Ms: 200, Sent: 5, Lost: 0}, // ok=5, sum=1000
		},
	}, sHeaders)
	if code != 200 {
		t.Fatalf("POST /agent/monitor (post-restart): %d %v", code, out)
	}
	p.app.FlushAllMonitorBuckets()

	mergedRows, err := p.app.Store.RecentPingMinuteRows([]string{sID}, m.UnixMilli())
	if err != nil {
		t.Fatalf("RecentPingMinuteRows after merge: %v", err)
	}
	// SQLite integer division in UpsertPingMinute: (180*4 + 200*5) / 9 = 1720 / 9 = 191.
	if len(mergedRows) != 1 || mergedRows[0].Sent != 10 || mergedRows[0].Lost != 1 || mergedRows[0].MsAvg != 191 {
		t.Fatalf("expected merged post-restart row sent=10 lost=1 avg=191, got %+v", mergedRows)
	}
}
