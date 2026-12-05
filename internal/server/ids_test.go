package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func setupIDSTestEnv(t *testing.T) (*testMui, string, map[string]string, *telegramTestSink) {
	t.Helper()
	p := newTestMui(t)
	sink := setupTelegramRecorder(t, p, nil)

	serverID, agentHeaders := p.enroll("JP-IDS-01")
	// Initial heartbeat to populate SSHPorts & online status.
	code, repOut, _ := p.do("POST", "/agent/report", map[string]any{
		"agentVersion": "0.6.35",
		"sshPorts":     []int{22},
		"hostReported": true,
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("initial report: %d %v", code, repOut)
	}
	if !p.app.FlushTelegramForTest(2 * time.Second) {
		t.Fatalf("flush initial telegram queue")
	}
	_ = sink.take()
	return p, serverID, agentHeaders, sink
}

func takeIDSMessages(t *testing.T, p *testMui, sink *telegramTestSink) []string {
	t.Helper()
	if !p.app.FlushTelegramForTest(2 * time.Second) {
		t.Fatalf("flush telegram queue timed out")
	}
	return sink.take()
}

func TestIDSBruteForceStatsDefaultNoPushAndCompromiseCriticalAlert(t *testing.T) {
	p, serverID, agentHeaders, sink := setupIDSTestEnv(t)

	now := time.Now().UTC()
	// 1. Default bruteForceNotify is false: 25 failed attempts are recorded & shown in 24h stats,
	//    but MUST NOT push any Telegram notification.
	code, out, _ := p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:    now,
		LogSource: "journald",
		SSHFails: []shared.IDSSSHFail{
			{IP: "198.51.100.50", Count: 25},
			{IP: "198.51.100.51", Count: 4},
		},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("POST /agent/ids fails: %d %v", code, out)
	}
	if msgs := takeIDSMessages(t, p, sink); len(msgs) != 0 {
		t.Fatalf("brute-force should not push by default, got %d messages: %v", len(msgs), msgs)
	}

	// Verify 24h stats appear in GET /api/servers and GET /api/servers/{id}/ids.
	code, listOut, _ := p.do("GET", "/api/servers?limit=100", nil, nil)
	if code != 200 {
		t.Fatalf("GET /api/servers: %d %v", code, listOut)
	}
	items := listOut["items"].([]any)
	srvMap := items[0].(map[string]any)
	summary := srvMap["idsSummary"].(map[string]any)
	if int(summary["sshFails24h"].(float64)) != 29 || int(summary["sshUniqueIps24h"].(float64)) != 2 {
		t.Fatalf("unexpected GET /api/servers idsSummary: %#v", summary)
	}

	// 2. Same IP (198.51.100.50) now succeeds at SSH login -> MUST trigger immediate critical alert!
	code, out, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt: now.Add(30 * time.Second),
		SSHLogins: []shared.IDSSSHLogin{
			{At: now.Add(20 * time.Second), User: "root", IP: "198.51.100.50", Method: "password"},
		},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("POST /agent/ids compromise login: %d %v", code, out)
	}
	msgs := takeIDSMessages(t, p, sink)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "【高危】疑似 SSH 暴力破解成功") || !strings.Contains(msgs[0], "198.51.100.50") {
		t.Fatalf("expected critical compromise alert, got: %v", msgs)
	}

	// 3. Optional bruteForceNotify=true with custom threshold=5 triggers push and enforces burst cap.
	code, out, _ = p.do("PUT", "/api/settings/telegram", map[string]any{
		"events": map[string]any{
			"hostSecurity": map[string]any{
				"enabled":             true,
				"bruteForceNotify":    true,
				"bruteForceThreshold": 5,
			},
		},
	}, nil)
	if code != 200 {
		t.Fatalf("enable bruteForceNotify: %d %v", code, out)
	}
	code, out, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt: now.Add(time.Minute),
		SSHFails: []shared.IDSSSHFail{
			{IP: "198.51.100.61", Count: 6},
			{IP: "198.51.100.62", Count: 6},
			{IP: "198.51.100.63", Count: 6},
			{IP: "198.51.100.64", Count: 6},
			{IP: "198.51.100.65", Count: 6},
		},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("POST /agent/ids burst fails: %d %v", code, out)
	}
	msgs = takeIDSMessages(t, p, sink)
	// 3 individual alerts + 1 rate-limited summary = 4 total (not 5).
	if len(msgs) != 4 {
		t.Fatalf("expected 3 individual + 1 summary brute-force alerts, got %d: %v", len(msgs), msgs)
	}
	if !strings.Contains(msgs[3], "已限流汇总") {
		t.Fatalf("expected 4th alert to be burst summary, got: %s", msgs[3])
	}

	// Verify detail endpoint contains topFailIps and compromise event.
	code, detailOut, _ := p.do("GET", "/api/servers/"+serverID+"/ids", nil, nil)
	if code != 200 {
		t.Fatalf("GET /api/servers/{id}/ids: %d %v", code, detailOut)
	}
	events := detailOut["events"].([]any)
	foundCompromise := false
	for _, rawEv := range events {
		ev := rawEv.(map[string]any)
		if ev["kind"] == "ssh_compromise" && ev["severity"] == "critical" {
			foundCompromise = true
		}
	}
	if !foundCompromise {
		t.Fatalf("expected ssh_compromise event in detail, got: %#v", events)
	}
}

func TestIDSTrustedIPRecordsWithoutPushAndIndependentSwitches(t *testing.T) {
	p, serverID, agentHeaders, sink := setupIDSTestEnv(t)

	// Configure trusted IPs (single IPv4 + IPv6 CIDR).
	code, out, _ := p.do("PUT", "/api/settings/telegram", map[string]any{
		"events": map[string]any{
			"security": map[string]any{"enabled": true},
			"hostSecurity": map[string]any{
				"enabled":    true,
				"trustedIps": []string{"203.0.113.10", "2001:db8:abcd::/48"},
			},
		},
	}, nil)
	if code != 200 {
		t.Fatalf("save trustedIps: %d %v", code, out)
	}
	// Reject invalid CIDR cleanly.
	code, _, _ = p.do("PUT", "/api/settings/telegram", map[string]any{
		"events": map[string]any{
			"hostSecurity": map[string]any{
				"trustedIps": []string{"not-an-ip"},
			},
		},
	}, nil)
	if code != 400 {
		t.Fatalf("invalid trusted IP should return 400, got %d", code)
	}

	now := time.Now().UTC()
	// 1. Trusted IPv4 and IPv6 CIDR logins: recorded in DB, ZERO Telegram push!
	code, out, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt: now,
		SSHLogins: []shared.IDSSSHLogin{
			{At: now, User: "root", IP: "203.0.113.10", Method: "publickey"},
			{At: now, User: "ops", IP: "2001:db8:abcd::42", Method: "publickey"},
		},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("trusted login report: %d %v", code, out)
	}
	if msgs := takeIDSMessages(t, p, sink); len(msgs) != 0 {
		t.Fatalf("trusted IP logins must not push, got: %v", msgs)
	}
	code, detailOut, _ := p.do("GET", "/api/servers/"+serverID+"/ids", nil, nil)
	if code != 200 {
		t.Fatalf("detail: %d %v", code, detailOut)
	}
	if len(detailOut["events"].([]any)) != 2 {
		t.Fatalf("trusted logins must still be recorded, got %d events", len(detailOut["events"].([]any)))
	}

	// 2. Untrusted login pushes once, duplicate within 5-minute cooldown is deduplicated.
	code, _, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:    now.Add(10 * time.Second),
		SSHLogins: []shared.IDSSSHLogin{{At: now.Add(10 * time.Second), User: "root", IP: "198.51.100.77", Method: "publickey"}},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("untrusted login 1: %d", code)
	}
	code, _, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:    now.Add(20 * time.Second),
		SSHLogins: []shared.IDSSSHLogin{{At: now.Add(20 * time.Second), User: "root", IP: "198.51.100.77", Method: "publickey"}},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("untrusted login 2: %d", code)
	}
	if msgs := takeIDSMessages(t, p, sink); len(msgs) != 1 || !strings.Contains(msgs[0], "SSH 登录成功") {
		t.Fatalf("expected 1 deduplicated SSH login alert, got: %v", msgs)
	}

	// 3. Independent switch test: disable hostSecurity while keeping panel security enabled.
	code, _, _ = p.do("PUT", "/api/settings/telegram", map[string]any{
		"events": map[string]any{
			"security":     map[string]any{"enabled": true},
			"hostSecurity": map[string]any{"enabled": false},
		},
	}, nil)
	if code != 200 {
		t.Fatalf("toggle hostSecurity off: %d", code)
	}
	code, _, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:    now.Add(30 * time.Second),
		SSHLogins: []shared.IDSSSHLogin{{At: now.Add(30 * time.Second), User: "bob", IP: "198.51.100.88", Method: "password"}},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("host login while disabled: %d", code)
	}
	p.app.notifySecurityEvent("管理员登录成功", "203.0.113.5", "")
	msgs := takeIDSMessages(t, p, sink)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "管理员登录成功") {
		t.Fatalf("disabling hostSecurity must keep panel security alert working and suppress host alert, got: %v", msgs)
	}

	// Reverse: disable panel security while keeping hostSecurity enabled.
	code, _, _ = p.do("PUT", "/api/settings/telegram", map[string]any{
		"events": map[string]any{
			"security":     map[string]any{"enabled": false},
			"hostSecurity": map[string]any{"enabled": true},
		},
	}, nil)
	if code != 200 {
		t.Fatalf("toggle security off: %d", code)
	}
	p.app.notifySecurityEvent("管理员登录成功", "203.0.113.5", "")
	code, _, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:    now.Add(40 * time.Second),
		SSHLogins: []shared.IDSSSHLogin{{At: now.Add(40 * time.Second), User: "carol", IP: "198.51.100.99", Method: "password"}},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("host login while security off: %d", code)
	}
	msgs = takeIDSMessages(t, p, sink)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "SSH 登录成功") || !strings.Contains(msgs[0], "carol") {
		t.Fatalf("disabling panel security must not suppress hostSecurity alert, got: %v", msgs)
	}
}

func TestIDSSuspiciousPortMarkNormalAuthAndPurge(t *testing.T) {
	p, serverID, agentHeaders, sink := setupIDSTestEnv(t)

	// Unsigned request to POST /agent/ids must be rejected with 401.
	unsignedReq := httptest.NewRequest("POST", "/agent/ids", bytes.NewReader([]byte(`{"sentAt":"2026-12-05T00:00:00Z"}`)))
	unsignedReq.Header.Set("X-Server-ID", agentHeaders["X-Server-ID"])
	unsignedReq.Header.Set("Authorization", agentHeaders["Authorization"])
	rec := httptest.NewRecorder()
	p.handler.ServeHTTP(rec, unsignedReq)
	if rec.Code != 401 {
		t.Fatalf("unsigned /agent/ids expected 401, got %d", rec.Code)
	}

	// Unknown JSON field on POST /agent/ids must return 400 (strict DisallowUnknownFields).
	code, _, _ := p.do("POST", "/agent/ids", map[string]any{"sentAt": time.Now().UTC(), "unknownField": true}, agentHeaders)
	if code != 400 {
		t.Fatalf("unknown field on /agent/ids expected 400, got %d", code)
	}

	// Report baseline [8080] + suspicious [22 (SSH, filtered), 4444 (suspicious)].
	now := time.Now().UTC()
	code, out, _ := p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:           now,
		BaselineReported: true,
		BaselinePorts:    []shared.IDSListenPort{{Proto: "tcp", Port: 8080, Address: "0.0.0.0", Process: "nginx"}},
		SuspiciousPorts: []shared.IDSListenPort{
			{Proto: "tcp", Port: 22, Address: "0.0.0.0", Process: "sshd"},
			{Proto: "tcp", Port: 4444, Address: "0.0.0.0", Process: "python3", PID: 1234},
		},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("report suspicious port: %d %v", code, out)
	}
	msgs := takeIDSMessages(t, p, sink)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "tcp/4444") || strings.Contains(msgs[0], "tcp/22") {
		t.Fatalf("expected alert only for tcp/4444, got: %v", msgs)
	}

	// Verify baseline [8080] and suspicious [4444] appear in detail API.
	code, detailOut, _ := p.do("GET", "/api/servers/"+serverID+"/ids", nil, nil)
	if code != 200 {
		t.Fatalf("GET detail: %d %v", code, detailOut)
	}
	if len(detailOut["baselinePorts"].([]any)) != 1 || len(detailOut["suspiciousPorts"].([]any)) != 1 {
		t.Fatalf("unexpected ports in detail: baseline=%v suspicious=%v", detailOut["baselinePorts"], detailOut["suspiciousPorts"])
	}

	// Operator marks tcp/4444 as normal!
	code, detailOut, _ = p.do("POST", "/api/servers/"+serverID+"/ids/allowed-ports", map[string]any{
		"proto": "tcp", "port": 4444, "note": "internal tool",
	}, nil)
	if code != 200 {
		t.Fatalf("allow port: %d %v", code, detailOut)
	}
	if len(detailOut["suspiciousPorts"].([]any)) != 0 || len(detailOut["allowedPorts"].([]any)) != 1 {
		t.Fatalf("marking normal should move 4444 to allowedPorts: %#v", detailOut)
	}

	// Re-reporting 4444 after marking normal must NOT re-alert or reappear in suspiciousPorts.
	code, _, _ = p.do("POST", "/agent/ids", shared.IDSReport{
		SentAt:          now.Add(8 * time.Hour),
		SuspiciousPorts: []shared.IDSListenPort{{Proto: "tcp", Port: 4444, Address: "0.0.0.0", Process: "python3"}},
	}, agentHeaders)
	if code != 200 {
		t.Fatalf("re-report allowed port: %d", code)
	}
	if msgs := takeIDSMessages(t, p, sink); len(msgs) != 0 {
		t.Fatalf("allowed port 4444 should not alert again, got: %v", msgs)
	}

	// Undo allowed port works cleanly.
	code, detailOut, _ = p.do("DELETE", "/api/servers/"+serverID+"/ids/allowed-ports?proto=tcp&port=4444", nil, nil)
	if code != 200 || len(detailOut["allowedPorts"].([]any)) != 0 {
		t.Fatalf("delete allowed port failed: %d %v", code, detailOut)
	}

	// Purge server cleans all IDS tables.
	if err := p.app.purgeServer(serverID); err != nil {
		t.Fatalf("purgeServer: %v", err)
	}
	for _, table := range []string{"mui_ids_ssh_fails", "mui_ids_events", "mui_ids_state", "mui_ids_allowed_ports"} {
		var count int
		if err := p.app.Store.DB.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE server_id=$1`, serverID).Scan(&count); err != nil {
			t.Fatalf("query %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("%s retained %d rows after purgeServer", table, count)
		}
	}
}
