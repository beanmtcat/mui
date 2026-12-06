package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mui/internal/shared"
)

func loadVersionFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "versiondata", name))
	if err != nil {
		t.Fatalf("read testdata/versiondata/%s: %v", name, err)
	}
	return raw
}

func newTestVersionDataFetcher(t *testing.T, srv *httptest.Server, eolPathPrefix, githubPath string) *versionDataFetcher {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server url: %v", err)
	}
	f := &versionDataFetcher{
		eolBaseURL:   srv.URL + eolPathPrefix,
		githubURL:    srv.URL + githubPath,
		allowedHosts: map[string]bool{canonicalHTTPSHost(u): true},
	}
	client := srv.Client()
	client.Timeout = versionDataRequestTimeout
	client.CheckRedirect = f.checkRedirect
	f.client = client
	return f
}

func TestVersionDataRefreshSuccessPartialFailureValidationAndLimits(t *testing.T) {
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)

	// Disallowed second TLS server (to test cross-host redirect refusal) and plain HTTP server.
	otherTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(loadVersionFixture(t, "redis.json"))
	}))
	defer otherTLS.Close()
	plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(loadVersionFixture(t, "caddy.json"))
	}))
	defer plainHTTP.Close()

	var mu sync.Mutex
	mode := "ok"
	var seenUAs []string
	var totalReqs atomic.Int32

	mainTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalReqs.Add(1)
		mu.Lock()
		curMode := mode
		seenUAs = append(seenUAs, r.Header.Get("User-Agent"))
		mu.Unlock()

		if r.URL.Path == "/github/sing-box" {
			if curMode == "bad_github" {
				_, _ = w.Write([]byte(`{"tag_name":"v1.15.0-beta.1","prerelease":true,"draft":false,"published_at":"2026-12-06T00:00:00Z"}`))
				return
			}
			_, _ = w.Write(loadVersionFixture(t, "sing-box.json"))
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/eol/") {
			http.NotFound(w, r)
			return
		}
		prod := strings.TrimPrefix(r.URL.Path, "/eol/")
		switch curMode {
		case "ok":
			_, _ = w.Write(loadVersionFixture(t, prod+".json"))
		case "partial_fail":
			switch prod {
			case "redis":
				http.Error(w, "upstream down", http.StatusBadGateway)
			case "nginx":
				// > 1 MiB response must be rejected!
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"result":{"releases":[` + strings.Repeat(" ", versionDataMaxRespBytes+128) + `]}}`))
			case "caddy":
				// Cross-host redirect must be refused!
				http.Redirect(w, r, otherTLS.URL+"/stolen", http.StatusFound)
			case "haproxy":
				// HTTP downgrade redirect must be refused!
				http.Redirect(w, r, plainHTTP.URL+"/downgrade", http.StatusFound)
			case "mongodb":
				// Mix of invalid entries (illegal version, overlong version, bad date, future date) + 1 valid entry!
				_, _ = w.Write([]byte(`{"result":{"releases":[
					{"name":"bad;ver","releaseDate":"2025-01-01","isEol":false,"eolFrom":"2028-01-01","latest":{"name":"1.0.0","date":"2025-01-01"}},
					{"name":"` + strings.Repeat("1", 33) + `","releaseDate":"2025-01-01","isEol":false,"eolFrom":"2028-01-01"},
					{"name":"7.0","releaseDate":"1985-01-01","isEol":false,"eolFrom":"2028-01-01"},
					{"name":"7.1","releaseDate":"2025-01-01","isEol":false,"eolFrom":"2099-01-01"},
					{"name":"7.2","releaseDate":"not-a-date","isEol":false},
					{"name":"8.0","releaseDate":"2024-10-31","isEol":false,"eolFrom":"2029-10-31","latest":{"name":"8.0.38","date":"2026-11-10"}}
				]}}`))
			case "mysql":
				// All entries invalid -> product fails and keeps old cache!
				_, _ = w.Write([]byte(`{"result":{"releases":[
					{"name":"bad version","releaseDate":"2025-01-01"},
					{"name":"8.0","releaseDate":"1980-01-01"}
				]}}`))
			default:
				_, _ = w.Write(loadVersionFixture(t, prod+".json"))
			}
		}
	}))
	defer mainTLS.Close()

	p := newTestMui(t)
	p.app.healthNow = func() time.Time { return now }
	p.app.versionDataFetchFn = nil
	p.app.versionDataFetcher = newTestVersionDataFetcher(t, mainTLS, "/eol", "/github/sing-box")

	// 1. Successful full refresh updates cache for all 13 products and sends generic User-Agent.
	p.app.runVersionDataRefresh()
	rows, err := p.store.LoadAllVersionData()
	if err != nil {
		t.Fatalf("LoadAllVersionData: %v", err)
	}
	if len(rows) != len(trackedVersionProducts) {
		t.Fatalf("expected %d cached products, got %d", len(trackedVersionProducts), len(rows))
	}
	if rows["sing-box"].Data == nil || rows["sing-box"].Data.Latest != "1.14.8" {
		t.Fatalf("sing-box cache unexpected: %+v", rows["sing-box"])
	}
	if rows["postgresql"].Data == nil || len(rows["postgresql"].Data.Cycles) < 10 {
		t.Fatalf("postgresql cache unexpected: %+v", rows["postgresql"])
	}
	mu.Lock()
	for _, ua := range seenUAs {
		if ua != versionDataUserAgent {
			t.Fatalf("expected User-Agent=%q, got %q", versionDataUserAgent, ua)
		}
	}
	mu.Unlock()
	redisFetched1 := rows["redis"].FetchedAt
	nginxFetched1 := rows["nginx"].FetchedAt
	mysqlCycles1 := len(rows["mysql"].Data.Cycles)

	// 2. Second refresh with failures, >1MB response, cross-host/HTTP redirects, and invalid entries.
	now2 := now.Add(25 * time.Hour)
	p.app.healthNow = func() time.Time { return now2 }
	mu.Lock()
	mode = "partial_fail"
	mu.Unlock()
	p.app.runVersionDataRefresh()

	rows2, err := p.store.LoadAllVersionData()
	if err != nil {
		t.Fatalf("LoadAllVersionData after partial fail: %v", err)
	}
	// redis (HTTP 502): old cache preserved, error recorded.
	if rows2["redis"].Data == nil || !rows2["redis"].FetchedAt.Equal(redisFetched1) || !strings.Contains(rows2["redis"].Error, "502") {
		t.Fatalf("redis failure must preserve old cache and record error: %+v", rows2["redis"])
	}
	// nginx (>1MB): old cache preserved, error recorded.
	if rows2["nginx"].Data == nil || !rows2["nginx"].FetchedAt.Equal(nginxFetched1) || !strings.Contains(rows2["nginx"].Error, "1 MB") {
		t.Fatalf("nginx oversized response must be rejected & preserve cache: %+v", rows2["nginx"])
	}
	// caddy (cross-host redirect): refused & old cache preserved.
	if rows2["caddy"].Data == nil || !strings.Contains(rows2["caddy"].Error, "refused") {
		t.Fatalf("caddy cross-host redirect must be refused: %+v", rows2["caddy"])
	}
	// haproxy (HTTP downgrade redirect): refused & old cache preserved.
	if rows2["haproxy"].Data == nil || !strings.Contains(rows2["haproxy"].Error, "refused") {
		t.Fatalf("haproxy HTTP downgrade redirect must be refused: %+v", rows2["haproxy"])
	}
	// mongodb (mixed valid/invalid): invalid entries discarded, only valid 8.0 kept!
	if rows2["mongodb"].Data == nil || len(rows2["mongodb"].Data.Cycles) != 1 || rows2["mongodb"].Data.Cycles[0].Cycle != "8.0" {
		t.Fatalf("mongodb must discard invalid entries and keep only valid 8.0: %+v", rows2["mongodb"])
	}
	// mysql (all invalid): failed & old cache preserved!
	if rows2["mysql"].Data == nil || len(rows2["mysql"].Data.Cycles) != mysqlCycles1 || rows2["mysql"].Error == "" {
		t.Fatalf("mysql all-invalid must fail and preserve old cache: %+v", rows2["mysql"])
	}

	// 3. Prerelease GitHub release must be rejected.
	mu.Lock()
	mode = "bad_github"
	mu.Unlock()
	p.app.runVersionDataRefresh()
	rows3, _ := p.store.LoadAllVersionData()
	if rows3["sing-box"].Data == nil || rows3["sing-box"].Data.Latest != "1.14.8" || rows3["sing-box"].Error == "" {
		t.Fatalf("sing-box prerelease must be rejected and preserve 1.14.8: %+v", rows3["sing-box"])
	}

	// 4. Disabling online fetch stops ALL requests (assert counter == 0).
	code, body := healthAPICall(p, "PUT", "/api/settings/health", map[string]any{"fetchVersionData": false})
	if code != 200 {
		t.Fatalf("disable fetchVersionData: %d %s", code, body)
	}
	beforeDisabled := totalReqs.Load()
	p.app.maybePrefetchVersionData()
	p.app.runVersionDataRefresh()
	p.app.waitVersionDataRefresh()
	code, _ = healthAPICall(p, "POST", "/api/settings/health/version-data/refresh", nil)
	if code != 400 {
		t.Fatalf("manual refresh while disabled: want 400, got %d", code)
	}
	if totalReqs.Load() != beforeDisabled {
		t.Fatalf("expected 0 outbound requests when fetchVersionData=false, got %d", totalReqs.Load()-beforeDisabled)
	}
}

func TestVersionDataConcurrentDeduplicationAndManualCooldown(t *testing.T) {
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	gate := make(chan struct{})
	var reqCount atomic.Int32
	var startedOnce sync.Once
	startedCh := make(chan struct{})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		startedOnce.Do(func() { close(startedCh) })
		<-gate
		if r.URL.Path == "/github/sing-box" {
			_, _ = w.Write(loadVersionFixture(t, "sing-box.json"))
			return
		}
		prod := strings.TrimPrefix(r.URL.Path, "/eol/")
		_, _ = w.Write(loadVersionFixture(t, prod+".json"))
	}))
	defer srv.Close()

	p := newTestMui(t)
	p.app.healthNow = func() time.Time { return now }
	p.app.versionDataFetchFn = nil
	p.app.versionDataFetcher = newTestVersionDataFetcher(t, srv, "/eol", "/github/sing-box")

	// Fire 5 concurrent manual refresh requests -> only 1 should start (202), others get 200.
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := healthAPICall(p, "POST", "/api/settings/health/version-data/refresh", nil)
			if code == http.StatusAccepted {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("expected exactly 1 accepted (202) refresh among 5 concurrent calls, got %d", accepted.Load())
	}

	<-startedCh
	// Also trigger maybePrefetchVersionData while in-flight -> must be ignored.
	p.app.maybePrefetchVersionData()
	close(gate)
	p.app.waitVersionDataRefresh()

	if got := int(reqCount.Load()); got != len(trackedVersionProducts) {
		t.Fatalf("expected exactly %d requests (1 per product), got %d", len(trackedVersionProducts), got)
	}

	// Clicking manual refresh again within 1 minute returns 200 with cooldownSeconds > 0 and triggers 0 requests.
	p.app.healthNow = func() time.Time { return now.Add(20 * time.Second) }
	code, body := healthAPICall(p, "POST", "/api/settings/health/version-data/refresh", nil)
	if code != http.StatusOK {
		t.Fatalf("repeat refresh within 1 minute: want 200, got %d %s", code, body)
	}
	var st shared.HealthVersionDataStatus
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.Started || st.CooldownSeconds <= 0 {
		t.Fatalf("expected started=false cooldownSeconds>0, got %+v", st)
	}
	if int(reqCount.Load()) != len(trackedVersionProducts) {
		t.Fatalf("cooldown click must not send any requests, got %d", reqCount.Load())
	}
}

func seedOnlineHealthServer(t *testing.T, p *testMui, name, agentToken string, seen time.Time) shared.Server {
	t.Helper()
	srv := shared.Server{
		ID: ID(), Name: name, Status: "online", ManagementMode: "online",
		AgentVersion: shared.HealthMinAgentVersion, FirewallMode: "ufw", LastSeen: &seen,
	}
	if _, err := p.store.DB.Exec(`INSERT INTO mui_servers(id,data,revision) VALUES($1,$2,$3)`, srv.ID, Marshal(srv), srv.Revision); err != nil {
		t.Fatalf("insert server %s: %v", name, err)
	}
	if _, err := p.store.DB.Exec(`UPDATE mui_servers SET agent_hash=$1,agent_signs=1 WHERE id=$2`, Hash(agentToken), srv.ID); err != nil {
		t.Fatalf("set agent hash: %v", err)
	}
	return srv
}

func TestAgentHealthEvaluationNeverCallsNetwork(t *testing.T) {
	p := newTestMui(t)
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	p.app.healthNow = func() time.Time { return now }

	// Seed a server + queued/running health.scan op directly (without triggering prefetch),
	// then poison the version-data client so ANY network attempt during /agent/health fails the test!
	token := "no-net-eval-token"
	srv := seedOnlineHealthServer(t, p, "srv-offline-eval", token, now)
	op := shared.Operation{
		ID:           ID(),
		ServerID:     srv.ID,
		Kind:         "health.scan",
		Status:       "running",
		FencingToken: "fence-nonet",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := p.store.PutOperation(op, shared.DesiredState{}); err != nil {
		t.Fatalf("PutOperation: %v", err)
	}

	p.app.versionDataFetcher = nil
	p.app.versionDataFetchFn = func(_ context.Context, prod trackedVersionProduct, _ time.Time) (productVersionData, error) {
		t.Errorf("FORBIDDEN: version data network fetch invoked during evaluation for product %s", prod.Product)
		return productVersionData{}, context.Canceled
	}

	facts := cleanPhaseCFacts(now)
	facts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "29.1.0",
		Containers: []shared.HealthDockerContainer{{
			Name:       "pg",
			Image:      "postgres:16.4-alpine",
			VersionEnv: map[string]string{"PG_VERSION": "16.4"},
		}},
	}
	upload := shared.HealthScanUpload{
		JobID:        op.ID,
		FencingToken: op.FencingToken,
		ScannedAt:    now,
		AgentVersion: shared.HealthMinAgentVersion,
		Facts:        facts,
	}
	raw, _ := json.Marshal(upload)
	req := httptest.NewRequest("POST", "/agent/health", strings.NewReader(string(raw)))
	signHealthAgentRequest(req, srv.ID, token, raw, "80000000000000000000000000000001")
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("POST /agent/health: want 200, got %d %s", rec.Code, rec.Body.String())
	}

	// GET single report and GET fleet software must also never call network,
	// and since cache is empty (built-in data used), report must flag VersionDataStale=true!
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("GET detail: %d %s", code, body)
	}
	var rep shared.ServerHealthReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.VersionDataStale || rep.VersionDataUpdatedAt == "" {
		t.Fatalf("expected versionDataStale=true with builtin date, got stale=%v date=%q", rep.VersionDataStale, rep.VersionDataUpdatedAt)
	}

	code, fleetBody := healthAPICall(p, "GET", "/api/health/software", nil)
	if code != 200 {
		t.Fatalf("GET /api/health/software: %d %s", code, fleetBody)
	}
}

func TestVersionDataStoreSQLiteAndPostgres(t *testing.T) {
	runStoreCheck := func(t *testing.T, s *Store) {
		t.Helper()
		t1 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		t2 := t1.Add(2 * time.Hour)
		data := productVersionData{
			Product: "postgresql",
			Cycles:  []versionCycle{{Cycle: "16", EOLDate: "2028-11-09", Latest: "16.16"}},
		}
		if err := s.SaveVersionDataSuccess("postgresql", t1, data); err != nil {
			t.Fatalf("SaveVersionDataSuccess: %v", err)
		}
		// Failure must NOT overwrite data or fetched_at.
		if err := s.SaveVersionDataError("postgresql", "HTTP 503", t2); err != nil {
			t.Fatalf("SaveVersionDataError: %v", err)
		}
		rows, err := s.LoadAllVersionData()
		if err != nil {
			t.Fatalf("LoadAllVersionData: %v", err)
		}
		row := rows["postgresql"]
		if row.Data == nil || len(row.Data.Cycles) != 1 || row.Data.Cycles[0].Latest != "16.16" {
			t.Fatalf("data was overwritten on error: %+v", row)
		}
		if !row.FetchedAt.Equal(t1) {
			t.Fatalf("fetched_at=%v, want %v", row.FetchedAt, t1)
		}
		if row.Error != "HTTP 503" || !row.ErrorAt.Equal(t2) {
			t.Fatalf("error fields unexpected: %+v", row)
		}
		// Subsequent success clears error and updates data.
		t3 := t2.Add(time.Hour)
		data.Cycles[0].Latest = "16.17"
		if err := s.SaveVersionDataSuccess("postgresql", t3, data); err != nil {
			t.Fatalf("second SaveVersionDataSuccess: %v", err)
		}
		rows, _ = s.LoadAllVersionData()
		row = rows["postgresql"]
		if row.Error != "" || !row.ErrorAt.IsZero() || row.Data.Cycles[0].Latest != "16.17" || !row.FetchedAt.Equal(t3) {
			t.Fatalf("second success unexpected: %+v", row)
		}
	}

	t.Run("SQLite", func(t *testing.T) {
		s, err := NewStore(filepath.Join(t.TempDir(), "vd.db"), "Test-Secret-With-32-Bytes-1234!Aa")
		if err != nil {
			t.Fatalf("NewStore sqlite: %v", err)
		}
		t.Cleanup(func() { s.DB.Close() })
		runStoreCheck(t, s)
	})

	t.Run("PostgreSQL", func(t *testing.T) {
		dsn := strings.TrimSpace(os.Getenv("MUI_TEST_PG_DSN"))
		if dsn == "" {
			t.Skip("MUI_TEST_PG_DSN not set")
		}
		s, err := NewStore(dsn, "Test-Secret-With-32-Bytes-1234!Aa")
		if err != nil {
			t.Fatalf("NewStore pg: %v", err)
		}
		t.Cleanup(func() {
			_, _ = s.DB.Exec(`DELETE FROM mui_version_data WHERE product='postgresql'`)
			s.DB.Close()
		})
		runStoreCheck(t, s)
	})
}

func TestVersionDataSelectivePrefetchAndFailureBackoff(t *testing.T) {
	p := newTestMui(t)
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(t time.Time) {
		clockMu.Lock()
		now = t
		clockMu.Unlock()
	}
	p.app.healthNow = getNow

	builtin := loadBuiltinVersionData()
	// Seed all 13 products as freshly fetched at now, except redis (25h stale).
	for _, spec := range trackedVersionProducts {
		fetchedAt := getNow()
		if spec.Product == "redis" {
			fetchedAt = getNow().Add(-25 * time.Hour)
		}
		if err := p.store.SaveVersionDataSuccess(spec.Product, fetchedAt, builtin.Products[spec.Product]); err != nil {
			t.Fatalf("seed %s: %v", spec.Product, err)
		}
	}

	var reqMu sync.Mutex
	reqCounts := map[string]int{}
	failProduct := ""
	p.app.versionDataFetchFn = func(_ context.Context, prod trackedVersionProduct, _ time.Time) (productVersionData, error) {
		reqMu.Lock()
		reqCounts[prod.Product]++
		shouldFail := failProduct == prod.Product
		reqMu.Unlock()
		if shouldFail {
			return productVersionData{}, errors.New("HTTP 403 rate limit exceeded")
		}
		return builtin.Products[prod.Product], nil
	}

	srv := seedOnlineHealthServer(t, p, "srv-backoff", "tok-backoff", getNow())
	triggerScan := func() {
		t.Helper()
		// Keep the server's LastSeenAt fresh as injected clock advances and clear previous scan op
		// so every queueHealthScan call genuinely queues and runs prefetch.
		seen := getNow()
		srv.LastSeen = &seen
		if err := p.store.PutServer(srv); err != nil {
			t.Fatalf("refresh server heartbeat: %v", err)
		}
		if _, err := p.store.DB.Exec(`DELETE FROM mui_operations WHERE server_id=$1`, srv.ID); err != nil {
			t.Fatalf("clear ops: %v", err)
		}
		if _, _, err := p.app.queueHealthScan(srv.ID, "127.0.0.1"); err != nil {
			t.Fatalf("queueHealthScan: %v", err)
		}
		p.app.waitVersionDataRefresh()
	}

	// 1. Only redis is >24h stale -> ONLY redis is requested; all 12 other products get 0 requests.
	triggerScan()
	reqMu.Lock()
	if reqCounts["redis"] != 1 {
		t.Fatalf("expected redis requested once, got %d", reqCounts["redis"])
	}
	for _, spec := range trackedVersionProducts {
		if spec.Product == "redis" {
			continue
		}
		if reqCounts[spec.Product] != 0 {
			t.Fatalf("expected fresh product %s to get 0 requests, got %d", spec.Product, reqCounts[spec.Product])
		}
	}
	// Reset counts and simulate sing-box continuously failing (stale/empty cache).
	reqCounts = map[string]int{}
	failProduct = "sing-box"
	reqMu.Unlock()

	if _, err := p.store.DB.Exec(`DELETE FROM mui_version_data WHERE product='sing-box'`); err != nil {
		t.Fatalf("delete sing-box cache: %v", err)
	}

	// 2. Call queueHealthScan 50 times while advancing time by 1 minute per call (total 49m < 1h).
	// sing-box must be fetched ONLY ONCE; all other products 0 times.
	failStart := getNow()
	for i := 0; i < 50; i++ {
		setNow(failStart.Add(time.Duration(i) * time.Minute))
		triggerScan()
	}
	reqMu.Lock()
	if reqCounts["sing-box"] != 1 {
		t.Fatalf("expected failing sing-box to be requested only once within 1h across 50 scans, got %d", reqCounts["sing-box"])
	}
	for _, spec := range trackedVersionProducts {
		if spec.Product == "sing-box" {
			continue
		}
		if reqCounts[spec.Product] != 0 {
			t.Fatalf("expected other product %s to get 0 requests during sing-box failure, got %d", spec.Product, reqCounts[spec.Product])
		}
	}
	reqMu.Unlock()

	// Verify GET /api/settings/health reports backoff retry window for sing-box.
	code, body := healthAPICall(p, "GET", "/api/settings/health", nil)
	if code != 200 {
		t.Fatalf("GET /api/settings/health: %d %s", code, body)
	}
	var settingsResp shared.HealthSettingsResponse
	if err := json.Unmarshal([]byte(body), &settingsResp); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	var foundSB *shared.HealthVersionDataProductStatus
	for i := range settingsResp.VersionData.Products {
		if settingsResp.VersionData.Products[i].Product == "sing-box" {
			foundSB = &settingsResp.VersionData.Products[i]
			break
		}
	}
	if foundSB == nil || foundSB.RetryAt == nil || foundSB.RetryAfterSeconds <= 0 {
		t.Fatalf("expected sing-box to report retryAt and retryAfterSeconds while backed off, got %+v", foundSB)
	}

	// 3. Advance past 1 hour (61 minutes after initial failure) -> sing-box is retried once.
	setNow(failStart.Add(61 * time.Minute))
	triggerScan()
	reqMu.Lock()
	if reqCounts["sing-box"] != 2 {
		t.Fatalf("expected sing-box to retry after >1h backoff, got count=%d", reqCounts["sing-box"])
	}
	for _, spec := range trackedVersionProducts {
		if spec.Product == "sing-box" {
			continue
		}
		if reqCounts[spec.Product] != 0 {
			t.Fatalf("expected fresh product %s still at 0 requests after 61m, got %d", spec.Product, reqCounts[spec.Product])
		}
	}
	reqMu.Unlock()

	// 4. Manual refresh ("立即刷新") ignores 1-hour backoff and refreshes ALL 13 products.
	setNow(failStart.Add(62 * time.Minute))
	code, body = healthAPICall(p, "POST", "/api/settings/health/version-data/refresh", nil)
	if code != http.StatusAccepted {
		t.Fatalf("manual refresh: want 202, got %d %s", code, body)
	}
	p.app.waitVersionDataRefresh()
	reqMu.Lock()
	if reqCounts["sing-box"] != 3 {
		t.Fatalf("expected manual refresh to bypass backoff for sing-box (want 3, got %d)", reqCounts["sing-box"])
	}
	for _, spec := range trackedVersionProducts {
		if spec.Product == "sing-box" {
			continue
		}
		if reqCounts[spec.Product] != 1 {
			t.Fatalf("expected manual refresh to fetch %s once, got %d", spec.Product, reqCounts[spec.Product])
		}
	}
	reqMu.Unlock()

	// 5. Manual refresh within 1-minute cooldown returns 200 without launching another fetch.
	setNow(failStart.Add(62*time.Minute + 20*time.Second))
	code, body = healthAPICall(p, "POST", "/api/settings/health/version-data/refresh", nil)
	if code != http.StatusOK {
		t.Fatalf("manual refresh inside 1m cooldown: want 200, got %d %s", code, body)
	}
	var coolStatus shared.HealthVersionDataStatus
	if err := json.Unmarshal([]byte(body), &coolStatus); err != nil {
		t.Fatalf("unmarshal cooldown status: %v", err)
	}
	if coolStatus.Started || coolStatus.CooldownSeconds <= 0 {
		t.Fatalf("expected cooldown response with started=false cooldownSeconds>0, got %+v", coolStatus)
	}
	reqMu.Lock()
	if reqCounts["sing-box"] != 3 {
		t.Fatalf("cooldown manual refresh must not issue extra fetch, got %d", reqCounts["sing-box"])
	}
	reqMu.Unlock()
}
