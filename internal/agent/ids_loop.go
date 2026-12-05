package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	idsPollInterval     = 30 * time.Second
	idsUnsupportedRetry = time.Hour
	idsMaxFailureWait   = 5 * time.Minute
)

type idsPendingBuffer struct {
	logSource     string
	logins        []shared.IDSSSHLogin
	fails         map[string]int64
	hasBaseline   bool
	baselinePorts []shared.IDSListenPort
	suspicious    map[int]shared.IDSListenPort
}

func (b *idsPendingBuffer) merge(delta shared.IDSReport) {
	if delta.LogSource != "" {
		b.logSource = delta.LogSource
	}
	if len(delta.SSHLogins) > 0 {
		b.logins = append(b.logins, delta.SSHLogins...)
		if len(b.logins) > idsMaxLoginsPerBatch {
			b.logins = append([]shared.IDSSSHLogin(nil), b.logins[len(b.logins)-idsMaxLoginsPerBatch:]...)
		}
	}
	if len(delta.SSHFails) > 0 {
		if b.fails == nil {
			b.fails = map[string]int64{}
		}
		for _, f := range delta.SSHFails {
			if f.IP != "" && f.Count > 0 {
				b.fails[f.IP] += f.Count
			}
		}
		if len(b.fails) > idsMaxFailsPerBatch {
			trimmed := capIDSFails(b.fails, idsMaxFailsPerBatch)
			b.fails = make(map[string]int64, len(trimmed))
			for _, f := range trimmed {
				b.fails[f.IP] = f.Count
			}
		}
	}
	if delta.BaselineReported {
		b.hasBaseline = true
		b.baselinePorts = slices.Clone(delta.BaselinePorts)
	}
	if len(delta.SuspiciousPorts) > 0 {
		if b.suspicious == nil {
			b.suspicious = map[int]shared.IDSListenPort{}
		}
		for _, p := range delta.SuspiciousPorts {
			if p.Port > 0 && len(b.suspicious) < idsMaxPortsPerBatch {
				b.suspicious[p.Port] = p
			}
		}
	}
}

func (b *idsPendingBuffer) hasPayload() bool {
	return len(b.logins) > 0 || len(b.fails) > 0 || len(b.suspicious) > 0 || b.hasBaseline
}

func (b *idsPendingBuffer) snapshot(now time.Time) shared.IDSReport {
	var suspicious []shared.IDSListenPort
	if len(b.suspicious) > 0 {
		suspicious = make([]shared.IDSListenPort, 0, len(b.suspicious))
		for _, p := range b.suspicious {
			suspicious = append(suspicious, p)
		}
		slices.SortFunc(suspicious, func(a, c shared.IDSListenPort) int { return a.Port - c.Port })
	}
	return shared.IDSReport{
		SentAt:           now.UTC(),
		LogSource:        b.logSource,
		SSHLogins:        slices.Clone(b.logins),
		SSHFails:         capIDSFails(b.fails, idsMaxFailsPerBatch),
		BaselineReported: b.hasBaseline,
		BaselinePorts:    slices.Clone(b.baselinePorts),
		SuspiciousPorts:  suspicious,
	}
}

func (b *idsPendingBuffer) clearDelivered() {
	b.logins = nil
	b.fails = nil
	b.suspicious = nil
	b.hasBaseline = false
	b.baselinePorts = nil
}

func (b *idsPendingBuffer) clearTransientKeepBaseline() {
	b.logins = nil
	b.fails = nil
	b.suspicious = nil
}

type idsStepOutcome int

const (
	idsOutcomeOK idsStepOutcome = iota
	idsOutcomeNoop
	idsOutcomeUnsupported // Old panel (404/405/501): silent 1h probe backoff
	idsOutcomeRevoked     // 410 Gone: stop loop permanently
	idsOutcomeError
)

func runIDSStep(
	ctx context.Context,
	buf *idsPendingBuffer,
	poll func() (shared.IDSReport, error),
	post func(context.Context, shared.IDSReport) error,
	now time.Time,
) (idsStepOutcome, error) {
	delta, err := poll()
	if err == nil {
		buf.merge(delta)
	}
	if !buf.hasPayload() {
		return idsOutcomeNoop, nil
	}
	payload := buf.snapshot(now)
	if err := post(ctx, payload); err != nil {
		var statusErr *serverStatusError
		if errors.As(err, &statusErr) {
			if statusErr.Status == http.StatusGone {
				return idsOutcomeRevoked, err
			}
			if statusErr.Status == http.StatusNotFound || statusErr.Status == http.StatusMethodNotAllowed || statusErr.Status == http.StatusNotImplemented {
				buf.clearTransientKeepBaseline()
				return idsOutcomeUnsupported, nil
			}
		}
		return idsOutcomeError, err
	}
	buf.clearDelivered()
	return idsOutcomeOK, nil
}

// RunIDS polls the privileged helper for incremental SSH auth events and new
// non-loopback listening TCP ports, posting batches on demand to POST /agent/ids.
// Completely isolated from heartbeats, job polling, and monitor uploads.
func RunIDS(ctx context.Context) {
	c, err := ReadConfig()
	if err != nil {
		return
	}
	if _, err := checkPanelURL(c.URL); err != nil {
		return
	}
	client, err := panelHTTPClient(c.AgentProxy, 15*time.Second)
	if err != nil {
		return
	}
	defer func() { client.CloseIdleConnections() }()

	refreshClient := func() {
		next, err := ReadConfig()
		if err != nil {
			return
		}
		if next.URL != c.URL || next.ServerID != c.ServerID || next.Token != c.Token {
			return
		}
		if proxyEqual(next.AgentProxy, c.AgentProxy) {
			return
		}
		replacement, err := panelHTTPClient(next.AgentProxy, 15*time.Second)
		if err != nil {
			return
		}
		client.CloseIdleConnections()
		client, c = replacement, next
	}

	endpoint := strings.TrimRight(c.URL, "/") + "/agent/ids"
	var buf idsPendingBuffer
	consecutiveFailures := 0
	var unsupportedUntil time.Time

	waitFor := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	// Small startup delay so helper startup and initial heartbeat settle first.
	if !waitFor(5 * time.Second) {
		return
	}

	for {
		refreshClient()
		now := time.Now()
		// When connected to an older panel that returned 404/405/501, stay quiet
		// for 1 hour without logging or flooding, then probe again once.
		if !unsupportedUntil.IsZero() && now.Before(unsupportedUntil) {
			if !waitFor(idsPollInterval) {
				return
			}
			continue
		}

		headers := map[string]string{
			"X-Server-ID":   c.ServerID,
			"Authorization": "Bearer " + c.Token,
		}
		outcome, sendErr := runIDSStep(ctx, &buf, QueryIDSPoll, func(parent context.Context, report shared.IDSReport) error {
			callCtx, cancel := context.WithTimeout(parent, 15*time.Second)
			defer cancel()
			return sendJSON(callCtx, client, http.MethodPost, endpoint, report, headers, nil, c.Token)
		}, now)

		switch outcome {
		case idsOutcomeRevoked:
			return
		case idsOutcomeUnsupported:
			consecutiveFailures = 0
			unsupportedUntil = time.Now().Add(idsUnsupportedRetry)
		case idsOutcomeOK, idsOutcomeNoop:
			consecutiveFailures = 0
			unsupportedUntil = time.Time{}
		case idsOutcomeError:
			consecutiveFailures++
			if shouldResetPanelClient(ctx, sendErr) {
				client = resetPanelClient(client, c.AgentProxy, 15*time.Second)
			}
			if consecutiveFailures == 1 {
				fmt.Fprintln(os.Stderr, "ids:", sendErr)
			}
		}

		delay := idsPollInterval
		if consecutiveFailures > 0 {
			delay = min(idsMaxFailureWait, backoffDelay(consecutiveFailures))
		}
		if !waitFor(delay) {
			return
		}
	}
}
