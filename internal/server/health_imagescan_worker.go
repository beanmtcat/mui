package server

import (
	"context"
	"errors"
	"log"
	"net/url"
	"strings"
	"time"

	"mui/internal/shared"
)

func parseTrivyURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("MUI_TRIVY_URL must be a valid http:// or https:// URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (a *App) trivyConfigured() bool {
	return strings.TrimSpace(a.trivyURL) != ""
}

func (a *App) effectiveTrivyCacheDir() string {
	if strings.TrimSpace(a.trivyCacheDir) != "" {
		return a.trivyCacheDir
	}
	return defaultTrivyCacheDir
}

func (a *App) effectiveImageScanTmpDir() string {
	if strings.TrimSpace(a.imageScanTmpDir) != "" {
		return a.imageScanTmpDir
	}
	return defaultImageScanTmp
}

func (a *App) effectiveImageScanRunner() imageScanRunner {
	if a.imageScanRunner != nil {
		return a.imageScanRunner
	}
	return newExecTrivyRunner()
}

func (a *App) detectTrivyVersion(ctx context.Context) string {
	a.imageScanVerMu.Lock()
	if a.imageScanVerLoaded {
		v := a.imageScanVersion
		a.imageScanVerMu.Unlock()
		return v
	}
	a.imageScanVerMu.Unlock()

	v := a.effectiveImageScanRunner().Version(ctx)
	if v != "" {
		a.imageScanVerMu.Lock()
		a.imageScanVersion = v
		a.imageScanVerLoaded = true
		a.imageScanVerMu.Unlock()
	}
	return v
}

// StartImageScanStartupCleanup sweeps leftover temp directories from previous
// crashes and resets any leftover running scans back to queued.
func (a *App) StartImageScanStartupCleanup() {
	if err := cleanupImageScanTmpDir(a.effectiveImageScanTmpDir()); err != nil {
		log.Printf("image scan tmp cleanup: %v", err)
	}
	if n, err := a.Store.ResetRunningImageScansOnStartup(a.healthClockNow()); err != nil {
		log.Printf("image scan startup reset: %v", err)
	} else if n > 0 {
		log.Printf("image scan startup reset %d leftover running job(s) to queued", n)
	}
}

func (a *App) signalImageScanWorker() {
	if a.imageScanWake == nil {
		return
	}
	select {
	case a.imageScanWake <- struct{}{}:
	default:
	}
}

// StartImageScanWorker runs the background loop that reclaims stale image scans
// and dispatches queued scans up to the global concurrency cap (2).
func (a *App) StartImageScanWorker(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		a.ProcessImageScanQueue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-a.imageScanWake:
		case <-ticker.C:
		}
	}
}

// ProcessImageScanQueue reclaims running scans stuck for >15 minutes and claims
// queued image scans up to the global concurrency limit (2), spawning one
// goroutine per claimed scan.
func (a *App) ProcessImageScanQueue(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := a.healthClockNow()
	reclaimed, err := a.Store.ReclaimStaleRunningImageScans(now)
	if err != nil {
		log.Printf("image scan reclaim stale: %v", err)
	}
	for _, r := range reclaimed {
		if a.imageScanOnComplete != nil {
			a.imageScanOnComplete(r.Digest, r.Platform)
		}
	}
	if !a.trivyConfigured() {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		claimed, err := a.Store.ClaimNextImageScan(a.healthClockNow(), maxImageScanConcurrency)
		if err != nil {
			log.Printf("image scan claim: %v", err)
			return
		}
		if claimed == nil {
			return
		}
		a.imageScanWG.Add(1)
		go func(item storedImageScan) {
			defer a.imageScanWG.Done()
			a.executeClaimedImageScan(ctx, item)
			a.signalImageScanWorker()
		}(*claimed)
	}
}

func (a *App) executeClaimedImageScan(parentCtx context.Context, item storedImageScan) {
	scanCtx, cancel := context.WithTimeout(parentCtx, imageScanPerImageTimout)
	defer cancel()

	parsed, err := parseAndValidateDigestReference(item.ImageRef)
	if err != nil {
		updated, cerr := a.Store.CompleteImageScan(
			item.Digest, item.Platform, shared.ImageScanStatusFailed,
			err.Error(), "", readTrivyDBUpdatedAt(a.effectiveTrivyCacheDir()), nil, a.healthClockNow(),
		)
		if cerr != nil {
			log.Printf("image scan complete invalid ref %s: %v", item.Digest, cerr)
			return
		}
		if updated && a.imageScanOnComplete != nil {
			a.imageScanOnComplete(item.Digest, item.Platform)
		}
		return
	}

	req := imageScanRunRequest{
		ImageRef:       parsed.Canonical,
		RegistryHost:   parsed.Host,
		Platform:       item.Platform,
		TrivyURL:       a.trivyURL,
		TrivyToken:     a.trivyToken,
		ScanTmpBaseDir: a.effectiveImageScanTmpDir(),
		TrivyCacheDir:  a.effectiveTrivyCacheDir(),
	}
	if parsed.Host == "docker.io" && a.imageScanDockerHubCreds != nil {
		req.DockerHubUser, req.DockerHubPass = a.imageScanDockerHubCreds()
	}

	resp, scanErr := a.effectiveImageScanRunner().Scan(scanCtx, req)
	now := a.healthClockNow()
	dbUpdated := resp.DBUpdatedAt
	if dbUpdated.IsZero() {
		dbUpdated = readTrivyDBUpdatedAt(a.effectiveTrivyCacheDir())
	}
	trivyVer := resp.TrivyVersion
	if trivyVer == "" {
		trivyVer = a.detectTrivyVersion(parentCtx)
	}
	if scanErr != nil {
		updated, cerr := a.Store.CompleteImageScan(
			item.Digest, item.Platform, shared.ImageScanStatusFailed,
			scanErr.Error(), trivyVer, dbUpdated, nil, now,
		)
		if cerr != nil {
			log.Printf("image scan mark failed %s (%s): %v", item.Digest, item.Platform, cerr)
			return
		}
		if updated && a.imageScanOnComplete != nil {
			a.imageScanOnComplete(item.Digest, item.Platform)
		}
		return
	}

	updated, cerr := a.Store.CompleteImageScan(
		item.Digest, item.Platform, shared.ImageScanStatusDone,
		"", trivyVer, dbUpdated, &resp.Result, now,
	)
	if cerr != nil {
		log.Printf("image scan mark done %s (%s): %v", item.Digest, item.Platform, cerr)
		return
	}
	if updated && a.imageScanOnComplete != nil {
		a.imageScanOnComplete(item.Digest, item.Platform)
	}
}

// TrivyStatus gathers mui-trivy status for the health settings page.
func (a *App) TrivyStatus(now time.Time) shared.HealthTrivyStatus {
	st := shared.HealthTrivyStatus{
		Configured: a.trivyConfigured(),
	}
	if !st.Configured {
		return st
	}
	running, queued, storedVer, storedDBAt, err := a.Store.ImageScanQueueStats()
	if err != nil {
		log.Printf("image scan queue stats: %v", err)
	}
	st.Running = running
	st.Queued = queued

	dbAt := readTrivyDBUpdatedAt(a.effectiveTrivyCacheDir())
	if dbAt.IsZero() {
		dbAt = storedDBAt
	}
	if !dbAt.IsZero() {
		t := dbAt.UTC()
		st.DBUpdatedAt = &t
		if now.UTC().Sub(t) > imageScanDBStaleAge {
			st.DBStale = true
		}
	}

	ver := a.detectTrivyVersion(context.Background())
	if ver == "" {
		ver = storedVer
	}
	st.TrivyVersion = ver
	return st
}
