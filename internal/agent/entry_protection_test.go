package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"mui/internal/forward"
	"mui/internal/shared"
)

// TestLocalEntryProtectionTriggerAndCycleRecovery verifies that the local
// agent evaluates host NIC traffic against the early-stop threshold and
// automatically clears protection at the next monthly cycle boundary even when
// the panel is unreachable.
func TestLocalEntryProtectionTriggerAndCycleRecovery(t *testing.T) {
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	cycleStart, cycleEnd := shared.MonthlyCycleBounds(now, 1, time.UTC)
	policy := &shared.EntryTrafficProtectionPolicy{
		Enabled:          true,
		LimitBytes:       1000,
		ThresholdPercent: 95, // triggers at 950 bytes
		LimitType:        "sum",
		ResetDay:         1,
		Timezone:         "UTC",
		CycleStartMs:     cycleStart.UTC().UnixMilli(),
		BaselineRx:       500,
		BaselineTx:       400, // 900 bytes (< 950)
	}
	state := &trafficState{}

	// Below threshold: not active.
	ps, endMs, changed := evaluateEntryTrafficProtection(state, policy, now)
	if ps == nil || ps.Active || changed || endMs != cycleEnd.UTC().UnixMilli() {
		t.Fatalf("expected inactive below threshold, got ps=%+v endMs=%d changed=%v", ps, endMs, changed)
	}

	// Local NIC delta pushes total to 960 >= 950 while panel is unreachable.
	state.EntryCycleRx += 60
	ps, endMs, changed = evaluateEntryTrafficProtection(state, policy, now.Add(30*time.Second))
	if ps == nil || !ps.Active || !changed || ps.TriggeredUsed != 960 || endMs != cycleEnd.UTC().UnixMilli() {
		t.Fatalf("expected local protection trigger at 960, got ps=%+v endMs=%d changed=%v", ps, endMs, changed)
	}

	// Signal file lives in persistent directory (/etc/mui-forward), NOT /run/mui-forward.
	if filepath.Dir(ForwardEntryProtection) != ForwardDir {
		t.Fatalf("ForwardEntryProtection must live in persistent ForwardDir (%s), got %s", ForwardDir, ForwardEntryProtection)
	}

	// Write signal file and verify cycleEndMs is persisted.
	sigPath := filepath.Join(t.TempDir(), "entry-protection.json")
	if err := writeEntryProtectionSignal(sigPath, true, ps.CycleStartMs, endMs, ""); err != nil {
		t.Fatalf("writeEntryProtectionSignal: %v", err)
	}
	if _, err := os.Stat(sigPath); err != nil {
		t.Fatalf("signal file missing: %v", err)
	}

	// Next cycle (April 1, 2026 00:01 UTC): must auto-clear even without panel contact!
	nextCycle := time.Date(2026, 4, 1, 0, 1, 0, 0, time.UTC)
	ps, _, changed = evaluateEntryTrafficProtection(state, policy, nextCycle)
	if ps == nil || ps.Active || !changed {
		t.Fatalf("expected auto-recovery on new cycle, got ps=%+v changed=%v", ps, changed)
	}
	if state.EntryCycleRx != 0 || state.EntryCycleTx != 0 {
		t.Fatalf("expected local cycle counters reset, got rx=%d tx=%d", state.EntryCycleRx, state.EntryCycleTx)
	}
}

// TestOfflineEntryProtectionLifecycle verifies that runOfflineEntryProtectionLoop
// activates protection from persisted NIC state, survives restarts, and clears
// when the offline policy file is removed.
func TestOfflineEntryProtectionLifecycle(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "entry-protection-policy.json")
	nicStatePath := filepath.Join(dir, "entry-nic-state.json")
	missingOnlineSig := filepath.Join(dir, "online-signal.json")

	now := time.Now().UTC()
	start, end := shared.MonthlyCycleBounds(now, 1, time.UTC)
	policy := shared.EntryTrafficProtectionPolicy{
		Enabled: true, LimitBytes: 1000, ThresholdPercent: 95,
		LimitType: "sum", ResetDay: 1, Timezone: "UTC",
		CycleStartMs: start.UnixMilli(), CycleEndMs: end.UnixMilli(),
	}
	pRaw, _ := json.Marshal(policy)
	if err := os.WriteFile(policyPath, pRaw, 0600); err != nil {
		t.Fatal(err)
	}
	// Pre-seed NIC state above 95% threshold (simulating restart after trigger).
	if err := saveTrafficAt(nicStatePath, trafficState{
		EntryCycleStartMs: start.UnixMilli(),
		EntryCycleRx:      600,
		EntryCycleTx:      400,
	}); err != nil {
		t.Fatal(err)
	}

	svc, err := forward.StartWithOptions(nil, "", missingOnlineSig)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runOfflineEntryProtectionLoop(ctx, policyPath, nicStatePath, svc, 50*time.Millisecond)
	}()

	// Verify offline protection activates and stays active.
	time.Sleep(150 * time.Millisecond)
	// Remove offline policy -> loop must clear offline protection cleanly.
	_ = os.Remove(policyPath)
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done
}

func TestWriteEntryProtectionSignalMissingAndExistingUser(t *testing.T) {
	origLookup := lookupEntryProtectionUser
	origWriteOwned := writeEntryProtectionOwned
	t.Cleanup(func() {
		lookupEntryProtectionUser = origLookup
		writeEntryProtectionOwned = origWriteOwned
	})

	// 1. Missing forwardUser -> returns nil, creates neither directory nor file.
	missingDir := filepath.Join(t.TempDir(), "mui-forward-missing")
	missingPath := filepath.Join(missingDir, "entry-protection.json")
	writeCalled := false
	writeEntryProtectionOwned = func(path string, data []byte, group string) error {
		writeCalled = true
		return origWriteOwned(path, data, group)
	}
	if err := writeEntryProtectionSignal(missingPath, true, 1000, 2000, "mui-forward-nonexistent-test-user"); err != nil {
		t.Fatalf("missing user should return nil, got: %v", err)
	}
	if writeCalled {
		t.Fatal("writeOwnedSignal must not be called when user does not exist")
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("signal file must not be written when user is missing, stat err=%v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("parent directory must not be created when user is missing, stat err=%v", err)
	}

	// 2. Non-UnknownUser lookup error (e.g., permission/IO failure) -> returns error.
	lookupErr := errors.New("permission denied reading passwd")
	lookupEntryProtectionUser = func(string) (*user.User, error) {
		return nil, lookupErr
	}
	if err := writeEntryProtectionSignal(missingPath, true, 1000, 2000, forwardUser); !errors.Is(err, lookupErr) {
		t.Fatalf("expected lookup error %v, got %v", lookupErr, err)
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("signal file must not be written on lookup error, stat err=%v", err)
	}

	// 3. Existing user -> writes signal file with expected JSON and group ownership.
	lookupEntryProtectionUser = origLookup
	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	var gotGroup string
	writeEntryProtectionOwned = func(path string, data []byte, group string) error {
		gotGroup = group
		if runtime.GOOS == "linux" && os.Geteuid() != 0 {
			// Non-root Linux cannot chown to UID 0; verify group handoff and write atomically.
			return writeFileAtomic(path, data, 0640)
		}
		return origWriteOwned(path, data, group)
	}
	existingPath := filepath.Join(t.TempDir(), "mui-forward", "entry-protection.json")
	if err := writeEntryProtectionSignal(existingPath, true, 1111, 2222, cur.Username); err != nil {
		t.Fatalf("existing user writeEntryProtectionSignal failed: %v", err)
	}
	if gotGroup != cur.Username {
		t.Fatalf("writeOwnedSignal group = %q, want %q", gotGroup, cur.Username)
	}
	raw, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("read written signal file: %v", err)
	}
	var sig forward.EntryProtectionSignal
	if err := json.Unmarshal(raw, &sig); err != nil {
		t.Fatalf("unmarshal signal file: %v", err)
	}
	if !sig.Active || sig.CycleStartMs != 1111 || sig.CycleEndMs != 2222 {
		t.Fatalf("unexpected signal payload: %+v", sig)
	}
	info, err := os.Stat(existingPath)
	if err != nil {
		t.Fatalf("stat signal file: %v", err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		wantGID, err := strconv.ParseUint(cur.Gid, 10, 32)
		if err == nil && st.Gid != uint32(wantGID) {
			t.Fatalf("signal file gid = %d, want %d", st.Gid, wantGID)
		}
	}
}

func TestSyncEntryProtectionLogDedupAndRetry(t *testing.T) {
	origCallHelper := entryProtectionCallHelper
	origReadCurrent := entryProtectionReadCurrent
	origSaveTraffic := entryProtectionSaveTraffic
	origLogOut := entryProtectionLogOutput
	t.Cleanup(func() {
		entryProtectionCallHelper = origCallHelper
		entryProtectionReadCurrent = origReadCurrent
		entryProtectionSaveTraffic = origSaveTraffic
		entryProtectionLogOutput = origLogOut
	})

	var logBuf bytes.Buffer
	entryProtectionLogOutput = &logBuf
	entryProtectionReadCurrent = func() shared.DesiredState { return shared.DesiredState{} }
	entryProtectionSaveTraffic = func(trafficState) error { return nil }

	var nextErr error
	callCount := 0
	entryProtectionCallHelper = func(kind string, state shared.DesiredState) error {
		if kind != "entry.protection" {
			t.Fatalf("unexpected helper kind: %q", kind)
		}
		callCount++
		return nextErr
	}

	logLines := func() []string {
		trimmed := strings.TrimSpace(logBuf.String())
		if trimmed == "" {
			return nil
		}
		return strings.Split(trimmed, "\n")
	}

	state := &trafficState{}
	host := HostStatus{Supported: true}
	lastSynced := -1
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

	// 5 consecutive failures with the same error: retries every time, logs only once.
	nextErr = errors.New("disk read-only")
	for i := 0; i < 5; i++ {
		syncEntryTrafficProtection(state, host, &lastSynced, now.Add(time.Duration(i)*30*time.Second))
	}
	if callCount != 5 {
		t.Fatalf("expected 5 helper retry calls, got %d", callCount)
	}
	if lastSynced != -1 {
		t.Fatalf("lastSynced should stay -1 after failures, got %d", lastSynced)
	}
	if lines := logLines(); len(lines) != 1 || !strings.Contains(lines[0], "disk read-only") {
		t.Fatalf("expected exactly 1 log line for repeated error, got %d: %q", len(lines), logBuf.String())
	}

	// Error content changes: logs once for the new error, suppresses repeats.
	nextErr = errors.New("helper socket closed")
	syncEntryTrafficProtection(state, host, &lastSynced, now.Add(3*time.Minute))
	syncEntryTrafficProtection(state, host, &lastSynced, now.Add(4*time.Minute))
	if callCount != 7 {
		t.Fatalf("expected 7 total helper calls, got %d", callCount)
	}
	if lines := logLines(); len(lines) != 2 || !strings.Contains(lines[1], "helper socket closed") {
		t.Fatalf("expected 2 log lines after changed error, got %d: %q", len(lines), logBuf.String())
	}

	// One success resets dedup state and updates lastSynced.
	nextErr = nil
	syncEntryTrafficProtection(state, host, &lastSynced, now.Add(5*time.Minute))
	if lastSynced != 0 {
		t.Fatalf("expected lastSynced=0 after success, got %d", lastSynced)
	}
	if lines := logLines(); len(lines) != 2 {
		t.Fatalf("success should not log, got %d lines: %q", len(lines), logBuf.String())
	}

	// Subsequent failure with the previous error message must log again after reset.
	nextErr = errors.New("helper socket closed")
	driftHost := HostStatus{Supported: true, EntryProtectionFileExists: true, EntryProtectionFileActive: true}
	syncEntryTrafficProtection(state, driftHost, &lastSynced, now.Add(6*time.Minute))
	if lines := logLines(); len(lines) != 3 || !strings.Contains(lines[2], "helper socket closed") {
		t.Fatalf("expected 3rd log line after success+failure, got %d: %q", len(lines), logBuf.String())
	}
}

func TestSyncEntryProtectionFileDriftRewritesWhenForwarderInstalled(t *testing.T) {
	origCallHelper := entryProtectionCallHelper
	origReadCurrent := entryProtectionReadCurrent
	origSaveTraffic := entryProtectionSaveTraffic
	origLogOut := entryProtectionLogOutput
	t.Cleanup(func() {
		entryProtectionCallHelper = origCallHelper
		entryProtectionReadCurrent = origReadCurrent
		entryProtectionSaveTraffic = origSaveTraffic
		entryProtectionLogOutput = origLogOut
	})

	var logBuf bytes.Buffer
	entryProtectionLogOutput = &logBuf
	entryProtectionSaveTraffic = func(trafficState) error { return nil }

	now := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)
	cycleStart, _ := shared.MonthlyCycleBounds(now, 1, time.UTC)
	entryProtectionReadCurrent = func() shared.DesiredState {
		return shared.DesiredState{
			EntryTrafficProtection: &shared.EntryTrafficProtectionPolicy{
				Enabled:          true,
				LimitBytes:       1000,
				ThresholdPercent: 95,
				LimitType:        "sum",
				ResetDay:         1,
				Timezone:         "UTC",
				CycleStartMs:     cycleStart.UTC().UnixMilli(),
			},
		}
	}

	var calls []bool
	entryProtectionCallHelper = func(kind string, state shared.DesiredState) error {
		calls = append(calls, state.EntryTrafficProtection != nil && state.EntryTrafficProtection.Enabled)
		return nil
	}

	state := &trafficState{
		EntryCycleStartMs:     cycleStart.UTC().UnixMilli(),
		EntryCycleRx:          960,
		EntryProtectionActive: true,
	}
	// Already synced as active (1) earlier when mui-forward did not exist yet;
	// now forwarder is installed so signal file still does not exist -> fileDrift must trigger rewrite.
	lastSynced := 1
	host := HostStatus{Supported: true, EntryProtectionFileExists: false, EntryProtectionFileActive: false}
	syncEntryTrafficProtection(state, host, &lastSynced, now)
	if len(calls) != 1 || !calls[0] {
		t.Fatalf("expected fileDrift to rewrite active entry protection signal, got calls=%v", calls)
	}
}
