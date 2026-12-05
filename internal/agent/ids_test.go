package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestParseSSHLogSpoofedUsernameAndControlChars(t *testing.T) {
	now := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)

	// 1. Spoofed username trying to forge IPv4 source IP.
	spoofFail := `Failed password for invalid user x from 1.2.3.4 port 22 from 198.51.100.99 port 51234 ssh2`
	login, failIP := parseSSHLogMessage(spoofFail, now)
	if login != nil {
		t.Fatalf("expected failure, got login: %+v", login)
	}
	if failIP != "198.51.100.99" {
		t.Fatalf("spoofed username fooled parser: got %q, want 198.51.100.99", failIP)
	}

	// 2. Spoofed username including "ssh2" and real IPv6 peer at the tail.
	spoofV6 := `Failed password for invalid user admin from 1.2.3.4 port 22 ssh2 from 2001:db8::99 port 44321 ssh2`
	_, failIP = parseSSHLogMessage(spoofV6, now)
	if failIP != "2001:db8::99" {
		t.Fatalf("IPv6 spoofed username failed: got %q, want 2001:db8::99", failIP)
	}

	// 3. Spoofed maximum authentication attempts exceeded.
	spoofMax := `error: maximum authentication attempts exceeded for invalid user u from 10.0.0.1 port 22 from 203.0.113.77 port 60001 ssh2 [preauth]`
	_, failIP = parseSSHLogMessage(spoofMax, now)
	if failIP != "203.0.113.77" {
		t.Fatalf("max attempts spoof failed: got %q, want 203.0.113.77", failIP)
	}

	// 4. Username containing spaces, newlines, carriage returns, NUL, ANSI ESC, and >64 runes.
	longDirtyUser := "bad\r\n\t\x1b[31muser\x00 from 1.2.3.4 port 22 " + strings.Repeat("a", 80)
	dirtyLogin := "Accepted password for " + longDirtyUser + " from 198.51.100.88 port 54321 ssh2"
	login, failIP = parseSSHLogMessage(dirtyLogin, now)
	if failIP != "" || login == nil {
		t.Fatalf("expected login, got login=%+v failIP=%q", login, failIP)
	}
	if login.IP != "198.51.100.88" {
		t.Fatalf("login IP = %q, want 198.51.100.88", login.IP)
	}
	if login.Method != "password" {
		t.Fatalf("login Method = %q, want password", login.Method)
	}
	if strings.ContainsAny(login.User, "\r\n\t\x00\x1b") {
		t.Fatalf("control chars leaked into sanitized username: %q", login.User)
	}
	if len([]rune(login.User)) > idsMaxUserRunes {
		t.Fatalf("username not truncated: len=%d > %d (%q)", len([]rune(login.User)), idsMaxUserRunes, login.User)
	}

	// 5. Journald JSON byte-array MESSAGE (emitted by journalctl -o json when raw control bytes appear).
	rawMsg := "Failed password for invalid user foo\nbar\x1b[31m from 1.2.3.4 port 22 from 198.51.100.55 port 33333 ssh2"
	byteInts := make([]int, len(rawMsg))
	for i := 0; i < len(rawMsg); i++ {
		byteInts[i] = int(rawMsg[i])
	}
	jLine, _ := json.Marshal(map[string]any{
		"__CURSOR":             "s=abc;i=1",
		"__REALTIME_TIMESTAMP": "1733356800123456",
		"SYSLOG_IDENTIFIER":    "sshd",
		"MESSAGE":              byteInts,
	})
	cur, at, decoded, ok := parseJournaldLine(jLine)
	if !ok || cur != "s=abc;i=1" || at.IsZero() {
		t.Fatalf("parseJournaldLine byte array failed: ok=%v cur=%q at=%v", ok, cur, at)
	}
	_, failIP = parseSSHLogMessage(decoded, at)
	if failIP != "198.51.100.55" {
		t.Fatalf("journald byte array spoof failed: got %q, want 198.51.100.55", failIP)
	}

	// 6. Do not double-count bare "Invalid user" or legitimate multi-key "Failed publickey for root".
	for _, ignore := range []string{
		`Invalid user admin from 198.51.100.50 port 44444`,
		`Failed publickey for root from 203.0.113.10 port 51000 ssh2: ED25519 SHA256:abc`,
		`pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=198.51.100.50 user=root`,
	} {
		l, f := parseSSHLogMessage(ignore, now)
		if l != nil || f != "" {
			t.Fatalf("line should be ignored to avoid double/false counting: %q -> login=%+v fail=%q", ignore, l, f)
		}
	}
	// Invalid-user publickey spray SHOULD still be counted.
	_, failIP = parseSSHLogMessage(`Failed publickey for invalid user deploy from 198.51.100.66 port 45678 ssh2`, now)
	if failIP != "198.51.100.66" {
		t.Fatalf("invalid-user publickey failure not counted: got %q", failIP)
	}
}

// Covers real journald -o json output shapes from Debian 12, Ubuntu 24.04
// (socket-activated ssh@...service with sshd-session), and Rocky 9, plus
// verification that -u is never passed and the cursor persists across restarts.
func TestIDSJournaldRealDistroSamplesAndPersistentCursor(t *testing.T) {
	debian12Sample := strings.Join([]string{
		`{"__CURSOR":"s=deb12;i=100;b=1;m=1;t=1;x=1","__REALTIME_TIMESTAMP":"1764896401000000","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd","_COMM":"sshd","MESSAGE":"Accepted publickey for root from 203.0.113.10 port 52418 ssh2: ED25519 SHA256:abcdef"}`,
		`{"__CURSOR":"s=deb12;i=101;b=1;m=2;t=2;x=2","__REALTIME_TIMESTAMP":"1764896405000000","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd","_COMM":"sshd","MESSAGE":"Failed password for invalid user admin from 198.51.100.12 port 49122 ssh2"}`,
		`-- cursor: s=deb12;i=101;b=1;m=2;t=2;x=2`,
	}, "\n")

	ubuntu2404Sample := strings.Join([]string{
		`{"__CURSOR":"s=ubu24;i=200;b=2;m=1;t=1;x=1","__REALTIME_TIMESTAMP":"1764896460000000","_SYSTEMD_UNIT":"ssh@42-192.0.2.1:22-198.51.100.20:51234.service","SYSLOG_IDENTIFIER":"sshd-session","_COMM":"sshd-session","MESSAGE":"Accepted password for ubuntu from 198.51.100.20 port 51234 ssh2"}`,
		`{"__CURSOR":"s=ubu24;i=201;b=2;m=2;t=2;x=2","__REALTIME_TIMESTAMP":"1764896465000000","_SYSTEMD_UNIT":"ssh@43-192.0.2.1:22-198.51.100.21:51235.service","SYSLOG_IDENTIFIER":"sshd-session","_COMM":"sshd-session","MESSAGE":"Failed password for invalid user test from 198.51.100.21 port 51235 ssh2"}`,
		`-- cursor: s=ubu24;i=201;b=2;m=2;t=2;x=2`,
	}, "\n")

	rocky9Sample := strings.Join([]string{
		`{"__CURSOR":"s=rky9;i=300;b=3;m=1;t=1;x=1","__REALTIME_TIMESTAMP":"1764896520000000","_SYSTEMD_UNIT":"sshd.service","SYSLOG_IDENTIFIER":"sshd","_COMM":"sshd","MESSAGE":"Accepted keyboard-interactive/pam for ops from 2001:db8::42 port 40111 ssh2"}`,
		`{"__CURSOR":"s=rky9;i=301;b=3;m=2;t=2;x=2","__REALTIME_TIMESTAMP":"1764896525000000","_SYSTEMD_UNIT":"sshd.service","SYSLOG_IDENTIFIER":"sshd","_COMM":"sshd","MESSAGE":"Failed password for root from 198.51.100.30 port 40112 ssh2"}`,
		`-- cursor: s=rky9;i=301;b=3;m=2;t=2;x=2`,
	}, "\n")

	statePath := filepath.Join(t.TempDir(), "ids-state.json")
	var journalCalls [][]string
	responses := []string{
		// Call 1 (cold start): grabs tail cursor without replaying historical entries.
		`{"__CURSOR":"s=init;i=99;b=1;m=0;t=0;x=0","__REALTIME_TIMESTAMP":"1764896390000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for olduser from 192.0.2.9 port 11111 ssh2"}` + "\n-- cursor: s=init;i=99;b=1;m=0;t=0;x=0",
		debian12Sample,
		ubuntu2404Sample,
		rocky9Sample,
	}
	callIdx := 0

	fakeRun := func(name string, args ...string) (string, error) {
		if name == "ss" {
			return `LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))`, nil
		}
		if name == "journalctl" {
			// Must NEVER mix -u with -t.
			if slices.Contains(args, "-u") {
				t.Fatalf("journalctl must not pass -u alongside -t: %v", args)
			}
			if !slices.Contains(args, "sshd") || !slices.Contains(args, "sshd-session") {
				t.Fatalf("journalctl must filter -t sshd -t sshd-session: %v", args)
			}
			journalCalls = append(journalCalls, append([]string(nil), args...))
			out := responses[callIdx]
			if callIdx < len(responses)-1 {
				callIdx++
			}
			return out, nil
		}
		return "", errors.New("unsupported command: " + name)
	}

	c1 := newIDSCollector(statePath, fakeRun, func() bool { return false }, func() map[int]bool { return nil })
	// Poll 1: cold start captures initial cursor, MUST NOT emit historical "olduser" login.
	r0 := c1.Poll()
	if r0.LogSource != "journald" || len(r0.SSHLogins) != 0 || len(r0.SSHFails) != 0 {
		t.Fatalf("cold start should not replay history: %+v", r0)
	}

	// Poll 2: Debian 12 sample.
	r1 := c1.Poll()
	if len(r1.SSHLogins) != 1 || r1.SSHLogins[0].User != "root" || r1.SSHLogins[0].IP != "203.0.113.10" || r1.SSHLogins[0].Method != "publickey" {
		t.Fatalf("Debian 12 login mismatch: %+v", r1.SSHLogins)
	}
	if len(r1.SSHFails) != 1 || r1.SSHFails[0].IP != "198.51.100.12" || r1.SSHFails[0].Count != 1 {
		t.Fatalf("Debian 12 fail mismatch: %+v", r1.SSHFails)
	}
	if !slices.Contains(journalCalls[1], "s=init;i=99;b=1;m=0;t=0;x=0") {
		t.Fatalf("poll 2 did not resume from initial cursor: %v", journalCalls[1])
	}

	// Simulate Agent/Helper restart: brand-new collector reading the persisted ids-state.json!
	c2 := newIDSCollector(statePath, fakeRun, func() bool { return false }, func() map[int]bool { return nil })
	// Poll 3 (first poll after restart): Ubuntu 24.04 socket-activated sshd-session sample.
	r2 := c2.Poll()
	if !slices.Contains(journalCalls[2], "--after-cursor") || !slices.Contains(journalCalls[2], "s=deb12;i=101;b=1;m=2;t=2;x=2") {
		t.Fatalf("after restart, collector did not resume from persisted cursor: %v", journalCalls[2])
	}
	if len(r2.SSHLogins) != 1 || r2.SSHLogins[0].User != "ubuntu" || r2.SSHLogins[0].IP != "198.51.100.20" || r2.SSHLogins[0].Method != "password" {
		t.Fatalf("Ubuntu 24.04 login mismatch: %+v", r2.SSHLogins)
	}
	if len(r2.SSHFails) != 1 || r2.SSHFails[0].IP != "198.51.100.21" {
		t.Fatalf("Ubuntu 24.04 fail mismatch: %+v", r2.SSHFails)
	}

	// Poll 4: Rocky 9 sample.
	r3 := c2.Poll()
	if len(r3.SSHLogins) != 1 || r3.SSHLogins[0].User != "ops" || r3.SSHLogins[0].IP != "2001:db8::42" || r3.SSHLogins[0].Method != "keyboard-interactive/pam" {
		t.Fatalf("Rocky 9 login mismatch: %+v", r3.SSHLogins)
	}
	if len(r3.SSHFails) != 1 || r3.SSHFails[0].IP != "198.51.100.30" {
		t.Fatalf("Rocky 9 fail mismatch: %+v", r3.SSHFails)
	}
}

func TestIDSAuthLogFileTailRotationAndMissingSource(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	statePath := filepath.Join(dir, "ids-state.json")
	if err := os.WriteFile(logPath, []byte("2026-12-05T00:00:01Z host sshd[10]: Accepted publickey for old from 192.0.2.1 port 10000 ssh2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	noJournal := func(name string, args ...string) (string, error) {
		if name == "ss" {
			return `LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))`, nil
		}
		return "", errors.New("no journalctl")
	}

	c := newIDSCollector(statePath, noJournal, func() bool { return true }, func() map[int]bool { return nil })
	c.authLogPaths = []string{logPath}

	// Cold start seeks to EOF and ignores historical line.
	r0 := c.Poll()
	if r0.LogSource != logPath || len(r0.SSHLogins) != 0 {
		t.Fatalf("file cold start unexpected: %+v", r0)
	}

	// Append new ISO + BSD lines (simulating Debian / Alpine).
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("Dec  5 01:02:03 host sshd[11]: Failed password for root from 198.51.100.7 port 50001 ssh2\n")
	_, _ = f.WriteString("Dec  5 01:02:04 host sshd[11]: Failed password for root from 198.51.100.7 port 50002 ssh2\n")
	_, _ = f.WriteString("2026-12-05T01:02:05Z host sshd-session[12]: Accepted publickey for alice from 203.0.113.5 port 50003 ssh2\n")
	_ = f.Close()

	r1 := c.Poll()
	if len(r1.SSHLogins) != 1 || r1.SSHLogins[0].User != "alice" || r1.SSHLogins[0].IP != "203.0.113.5" {
		t.Fatalf("file delta login mismatch: %+v", r1.SSHLogins)
	}
	if len(r1.SSHFails) != 1 || r1.SSHFails[0].IP != "198.51.100.7" || r1.SSHFails[0].Count != 2 {
		t.Fatalf("file delta fail mismatch: %+v", r1.SSHFails)
	}

	// Simulate logrotate (truncate + write shorter new file).
	if err := os.WriteFile(logPath, []byte("Dec  5 02:00:00 host sshd[20]: Accepted password for bob from 198.51.100.88 port 41000 ssh2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r2 := c.Poll()
	if len(r2.SSHLogins) != 1 || r2.SSHLogins[0].User != "bob" || r2.SSHLogins[0].IP != "198.51.100.88" {
		t.Fatalf("post-logrotate read failed: %+v", r2.SSHLogins)
	}

	// Missing log source degrades silently to "none".
	cNone := newIDSCollector(filepath.Join(dir, "none-state.json"), noJournal, func() bool { return true }, func() map[int]bool { return nil })
	cNone.authLogPaths = []string{filepath.Join(dir, "does-not-exist.log")}
	rNone := cNone.Poll()
	if rNone.LogSource != "none" || len(rNone.SSHLogins) != 0 || len(rNone.SSHFails) != 0 {
		t.Fatalf("missing log source should return none cleanly: %+v", rNone)
	}
}

func TestIDSPortBaselinePersistenceAndNeverEvict(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ids-state.json")

	// Initial state: SSH:22, MUI node:50010, MUI Snell:20001, loopback 127.0.0.1:10085 & [::1]:53,
	// plus pre-existing Docker/Nginx port 8080.
	ssOutput := strings.Join([]string{
		`LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))`,
		`LISTEN 0 128 127.0.0.1:10085 0.0.0.0:* users:(("sing-box",pid=200,fd=4))`,
		`LISTEN 0 128 [::1]:53 [::]:* users:(("systemd-resolve",pid=201,fd=5))`,
		`LISTEN 0 128 [::]:50010 [::]:* users:(("sing-box",pid=200,fd=6))`,
		`LISTEN 0 128 0.0.0.0:20001 0.0.0.0:* users:(("sing-box",pid=200,fd=7))`,
		`LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=300,fd=8))`,
	}, "\n")

	runCmd := func(name string, args ...string) (string, error) {
		if name == "ss" {
			return ssOutput, nil
		}
		return "", errors.New("no journalctl")
	}
	managed := func() map[int]bool { return map[int]bool{50010: true, 20001: true} }

	c1 := newIDSCollector(statePath, runCmd, func() bool { return true }, managed)
	c1.authLogPaths = nil

	// Poll 1: records 8080 in baseline, NO suspicious alerts.
	r1 := c1.Poll()
	if !r1.BaselineReported || len(r1.BaselinePorts) != 1 || r1.BaselinePorts[0].Port != 8080 {
		t.Fatalf("expected baseline [8080], got reported=%v ports=%+v", r1.BaselineReported, r1.BaselinePorts)
	}
	if len(r1.SuspiciousPorts) != 0 {
		t.Fatalf("baseline poll must not emit suspicious alerts: %+v", r1.SuspiciousPorts)
	}

	// Poll 2: Docker container stops (8080 closes).
	ssOutput = `LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))`
	r2 := c1.Poll()
	if len(r2.SuspiciousPorts) != 0 {
		t.Fatalf("closing port should not alert: %+v", r2.SuspiciousPorts)
	}

	// Poll 3: Docker container restarts (8080 reopens) -> MUST NOT re-alert!
	ssOutput = strings.Join([]string{
		`LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))`,
		`LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=399,fd=8))`,
	}, "\n")
	r3 := c1.Poll()
	if len(r3.SuspiciousPorts) != 0 {
		t.Fatalf("restarted baseline port 8080 must not re-alert: %+v", r3.SuspiciousPorts)
	}

	// Simulate Agent/Helper upgrade restart while backdoor port 4444 opens during downtime!
	ssOutput = strings.Join([]string{
		`LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))`,
		`LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=399,fd=8))`,
		`LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("python3",pid=999,fd=9))`,
	}, "\n")
	c2 := newIDSCollector(statePath, runCmd, func() bool { return true }, managed)
	c2.authLogPaths = nil

	r4 := c2.Poll()
	if len(r4.SuspiciousPorts) != 1 || r4.SuspiciousPorts[0].Port != 4444 || r4.SuspiciousPorts[0].Process != "python3" {
		t.Fatalf("backdoor port opened during agent restart was missed: %+v", r4.SuspiciousPorts)
	}
	// Baseline is re-sent once on new helper process start so panel always knows it.
	if !r4.BaselineReported || len(r4.BaselinePorts) != 1 || r4.BaselinePorts[0].Port != 8080 {
		t.Fatalf("expected persisted baseline [8080] after restart, got %+v", r4.BaselinePorts)
	}

	// Poll 5: 4444 stays open -> already recorded in KnownPorts, must not alert again.
	r5 := c2.Poll()
	if len(r5.SuspiciousPorts) != 0 {
		t.Fatalf("already-seen port 4444 should not alert twice: %+v", r5.SuspiciousPorts)
	}
}

func TestRunIDSStepOldPanel404AndRevoked410(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	var buf idsPendingBuffer

	pollWithEvents := func() (shared.IDSReport, error) {
		return shared.IDSReport{
			SentAt:           now,
			LogSource:        "journald",
			BaselineReported: true,
			BaselinePorts:    []shared.IDSListenPort{{Proto: "tcp", Port: 8080, Address: "0.0.0.0"}},
			SSHLogins:        []shared.IDSSSHLogin{{At: now, User: "root", IP: "198.51.100.1", Method: "publickey"}},
		}, nil
	}

	// 1. Old panel returns 404 -> silent idsOutcomeUnsupported, clears transient logins, keeps baseline.
	outcome, err := runIDSStep(ctx, &buf, pollWithEvents, func(context.Context, shared.IDSReport) error {
		return &serverStatusError{Status: http.StatusNotFound, Body: "404 page not found"}
	}, now)
	if outcome != idsOutcomeUnsupported || err != nil {
		t.Fatalf("404 expected (idsOutcomeUnsupported, nil), got (%v, %v)", outcome, err)
	}
	if len(buf.logins) != 0 || !buf.hasBaseline || len(buf.baselinePorts) != 1 {
		t.Fatalf("404 should drop transient logins while retaining baseline: %+v", buf)
	}

	// 2. Panel later upgrades and returns 200 -> delivers retained baseline and clears buffer.
	var delivered shared.IDSReport
	outcome, err = runIDSStep(ctx, &buf, func() (shared.IDSReport, error) { return shared.IDSReport{}, nil }, func(_ context.Context, r shared.IDSReport) error {
		delivered = r
		return nil
	}, now)
	if outcome != idsOutcomeOK || err != nil || !delivered.BaselineReported || len(delivered.BaselinePorts) != 1 {
		t.Fatalf("post-upgrade 200 failed: outcome=%v err=%v delivered=%+v", outcome, err, delivered)
	}
	if buf.hasPayload() {
		t.Fatalf("buffer should be empty after 200 OK: %+v", buf)
	}

	// 3. Panel revokes agent (410 Gone) -> idsOutcomeRevoked.
	outcome, _ = runIDSStep(ctx, &buf, pollWithEvents, func(context.Context, shared.IDSReport) error {
		return &serverStatusError{Status: http.StatusGone, Body: "revoked"}
	}, now)
	if outcome != idsOutcomeRevoked {
		t.Fatalf("410 expected idsOutcomeRevoked, got %v", outcome)
	}
}

func newTestFileIDSCollector(t *testing.T, logPath, statePath string) *idsCollector {
	t.Helper()
	noJournal := func(name string, args ...string) (string, error) {
		if name == "ss" {
			return `LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))`, nil
		}
		return "", errors.New("no journalctl")
	}
	c := newIDSCollector(statePath, noJournal, func() bool { return true }, func() map[int]bool { return nil })
	c.authLogPaths = []string{logPath}
	return c
}

func sumIDSFailsForIP(report shared.IDSReport, ip string) int64 {
	var total int64
	for _, f := range report.SSHFails {
		if f.IP == ip {
			total += f.Count
		}
	}
	return total
}

func TestIDSAuthLogSkipsOverlong100KBLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	statePath := filepath.Join(dir, "ids-state.json")
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	c := newTestFileIDSCollector(t, logPath, statePath)
	r0 := c.Poll()
	if r0.LogSource != logPath {
		t.Fatalf("cold start LogSource = %q, want %q", r0.LogSource, logPath)
	}

	failLine := "Dec  5 01:02:03 host sshd[11]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2\n"
	longLine := "Dec  5 01:02:04 host sshd[11]: " + strings.Repeat("A", 100*1024) + "\n"
	content := failLine + longLine + failLine
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	var totalFails int64
	for i := 0; i < 4; i++ {
		rep := c.Poll()
		totalFails += sumIDSFailsForIP(rep, "1.2.3.4")
		if c.state.FileOffset == int64(len(content)) {
			break
		}
	}
	if totalFails != 2 {
		t.Fatalf("total fails for 1.2.3.4 = %d, want 2 (offset=%d size=%d)", totalFails, c.state.FileOffset, len(content))
	}
	if c.state.FileOffset != int64(len(content)) {
		t.Fatalf("FileOffset = %d, want %d", c.state.FileOffset, len(content))
	}
}

func TestIDSAuthLogWaitsForIncompleteTrailingLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	statePath := filepath.Join(dir, "ids-state.json")
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	c := newTestFileIDSCollector(t, logPath, statePath)
	_ = c.Poll()

	line1 := "Dec  5 01:02:03 host sshd[11]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
	line2Part1 := "Dec  5 01:02:04 host sshd[11]: Failed password for root "
	line2Part2 := "from 1.2.3.4 port 22 ssh2\n"

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line1 + line2Part1)
	_ = f.Close()

	// Poll 1: only complete line1 is parsed; offset must stop at the start of line2Part1.
	r1 := c.Poll()
	if got := sumIDSFailsForIP(r1, "1.2.3.4"); got != 1 {
		t.Fatalf("poll 1 fails = %d, want 1", got)
	}
	if c.state.FileOffset != int64(len(line1)) {
		t.Fatalf("poll 1 FileOffset = %d, want %d (start of partial line)", c.state.FileOffset, len(line1))
	}

	// Finish line2 with '\n' and poll again -> line2 is parsed completely.
	f, err = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line2Part2)
	_ = f.Close()

	r2 := c.Poll()
	if got := sumIDSFailsForIP(r2, "1.2.3.4"); got != 1 {
		t.Fatalf("poll 2 fails = %d, want 1", got)
	}
	wantSize := int64(len(line1) + len(line2Part1) + len(line2Part2))
	if c.state.FileOffset != wantSize {
		t.Fatalf("poll 2 FileOffset = %d, want %d", c.state.FileOffset, wantSize)
	}

	// Exception: an incomplete trailing line that already exceeds 64KB must be skipped, not stall.
	overlongPartial := strings.Repeat("B", 70*1024)
	f, err = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(overlongPartial)
	_ = f.Close()

	_ = c.Poll()
	wantAfterOverlong := wantSize + int64(len(overlongPartial))
	if c.state.FileOffset != wantAfterOverlong {
		t.Fatalf("overlong partial line stalled: FileOffset = %d, want %d", c.state.FileOffset, wantAfterOverlong)
	}

	// Appending the tail '\n' of the overlong line plus a valid line should skip the tail and parse the valid line.
	f, err = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	tailAndNext := "tail-ignored\n" + line1
	_, _ = f.WriteString(tailAndNext)
	_ = f.Close()

	r4 := c.Poll()
	if got := sumIDSFailsForIP(r4, "1.2.3.4"); got != 1 {
		t.Fatalf("poll after overlong partial tail fails = %d, want 1", got)
	}
	if c.state.FileOffset != wantAfterOverlong+int64(len(tailAndNext)) {
		t.Fatalf("final FileOffset = %d, want %d", c.state.FileOffset, wantAfterOverlong+int64(len(tailAndNext)))
	}
}

func TestIDSAuthLogSingleLineExceeding512KBAdvancesOffset(t *testing.T) {
	t.Run("with_newline", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		statePath := filepath.Join(dir, "ids-state.json")
		if err := os.WriteFile(logPath, nil, 0600); err != nil {
			t.Fatal(err)
		}

		c := newTestFileIDSCollector(t, logPath, statePath)
		_ = c.Poll()

		// 600KB single line with '\n' (even placing a fake syslog snippet near its tail must not be parsed),
		// followed by a real failure line.
		spoofTail := "Dec  5 01:02:03 host sshd[11]: Accepted password for root from 9.9.9.9 port 22 ssh2"
		hugeLine := strings.Repeat("Z", 600*1024) + spoofTail + "\n"
		afterLine := "Dec  5 01:02:05 host sshd[11]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
		content := hugeLine + afterLine
		if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}

		r1 := c.Poll()
		if c.state.FileOffset <= 0 {
			t.Fatalf("poll 1 offset did not advance on >512KB line: offset=%d", c.state.FileOffset)
		}
		if c.state.FileOffset > idsFileMaxBytesPerPoll {
			t.Fatalf("poll 1 exceeded idsFileMaxBytesPerPoll: offset=%d > %d", c.state.FileOffset, idsFileMaxBytesPerPoll)
		}
		if len(r1.SSHLogins) != 0 {
			t.Fatalf("unexpected login parsed from overlong line: %+v", r1.SSHLogins)
		}

		prev := c.state.FileOffset
		r2 := c.Poll()
		if c.state.FileOffset <= prev {
			t.Fatalf("poll 2 offset did not advance: prev=%d cur=%d", prev, c.state.FileOffset)
		}
		if c.state.FileOffset != int64(len(content)) {
			t.Fatalf("poll 2 FileOffset = %d, want %d", c.state.FileOffset, len(content))
		}
		if len(r2.SSHLogins) != 0 {
			t.Fatalf("spoofed tail of >512KB line was parsed as login: %+v", r2.SSHLogins)
		}
		if got := sumIDSFailsForIP(r2, "1.2.3.4"); got != 1 {
			t.Fatalf("valid line after >512KB line fails = %d, want 1", got)
		}
	})

	t.Run("without_newline", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		statePath := filepath.Join(dir, "ids-state.json")
		if err := os.WriteFile(logPath, nil, 0600); err != nil {
			t.Fatal(err)
		}

		c := newTestFileIDSCollector(t, logPath, statePath)
		_ = c.Poll()

		hugeNoNewline := strings.Repeat("W", 600*1024)
		if err := os.WriteFile(logPath, []byte(hugeNoNewline), 0600); err != nil {
			t.Fatal(err)
		}

		_ = c.Poll()
		if c.state.FileOffset != idsFileMaxBytesPerPoll {
			t.Fatalf("poll 1 FileOffset = %d, want %d", c.state.FileOffset, idsFileMaxBytesPerPoll)
		}

		_ = c.Poll()
		if c.state.FileOffset != int64(len(hugeNoNewline)) {
			t.Fatalf("poll 2 FileOffset = %d, want %d", c.state.FileOffset, len(hugeNoNewline))
		}
	})
}
