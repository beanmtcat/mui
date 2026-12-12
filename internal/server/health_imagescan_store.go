package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	imageScanCacheTTL          = 24 * time.Hour
	imageScanPrevResultMaxAge  = 7 * 24 * time.Hour
	imageScanFailedBackoff     = 1 * time.Hour
	imageScanNotFoundBackoff   = 24 * time.Hour
	imageScanRunningStaleAfter = 15 * time.Minute
	maxImageScanConcurrency    = 2
	// Distinct 64-bit PG advisory lock key for mui_image_scans ("muiimgsc").
	imageScanPGLockKey int64 = 0x6d7569696d677363
)

func imageScanFailedBackoffForError(errMsg string) time.Duration {
	if strings.HasPrefix(errMsg, imageScanErrRemoteNotFound) {
		return imageScanNotFoundBackoff
	}
	return imageScanFailedBackoff
}

const imageScanSelectCols = `digest,platform,image_ref,status,error,queued_at,started_at,finished_at,attempts,trivy_version,db_updated_at,result,prev_result,prev_finished_at,prev_db_updated_at,prev_trivy_version`

type imageScanKey struct {
	Digest   string
	Platform string
}

type storedImageScan struct {
	Digest           string
	Platform         string
	ImageRef         string
	Status           string
	Error            string
	QueuedAt         time.Time
	StartedAt        time.Time
	FinishedAt       time.Time
	Attempts         int
	TrivyVersion     string
	DBUpdatedAt      time.Time
	Result           *shared.HealthImageScanResult
	PrevResult       *shared.HealthImageScanResult
	PrevFinishedAt   time.Time
	PrevDBUpdatedAt  time.Time
	PrevTrivyVersion string
}

func scanStoredImageScanRow(scanner interface{ Scan(...any) error }) (storedImageScan, error) {
	var row storedImageScan
	var queuedMs, startedMs, finishedMs, dbUpdatedMs int64
	var prevFinishedMs, prevDBUpdatedMs int64
	var resultRaw, prevResultRaw string
	if err := scanner.Scan(
		&row.Digest, &row.Platform, &row.ImageRef, &row.Status, &row.Error,
		&queuedMs, &startedMs, &finishedMs, &row.Attempts, &row.TrivyVersion,
		&dbUpdatedMs, &resultRaw,
		&prevResultRaw, &prevFinishedMs, &prevDBUpdatedMs, &row.PrevTrivyVersion,
	); err != nil {
		return storedImageScan{}, err
	}
	if queuedMs > 0 {
		row.QueuedAt = time.UnixMilli(queuedMs).UTC()
	}
	if startedMs > 0 {
		row.StartedAt = time.UnixMilli(startedMs).UTC()
	}
	if finishedMs > 0 {
		row.FinishedAt = time.UnixMilli(finishedMs).UTC()
	}
	if dbUpdatedMs > 0 {
		row.DBUpdatedAt = time.UnixMilli(dbUpdatedMs).UTC()
	}
	if resultRaw != "" && resultRaw != "null" && resultRaw != "{}" {
		var parsed shared.HealthImageScanResult
		if json.Unmarshal([]byte(resultRaw), &parsed) == nil {
			row.Result = &parsed
		}
	}
	if prevFinishedMs > 0 {
		row.PrevFinishedAt = time.UnixMilli(prevFinishedMs).UTC()
	}
	if prevDBUpdatedMs > 0 {
		row.PrevDBUpdatedAt = time.UnixMilli(prevDBUpdatedMs).UTC()
	}
	if prevResultRaw != "" && prevResultRaw != "null" && prevResultRaw != "{}" {
		var parsedPrev shared.HealthImageScanResult
		if json.Unmarshal([]byte(prevResultRaw), &parsedPrev) == nil {
			row.PrevResult = &parsedPrev
		}
	}
	return row, nil
}

func (s *Store) withImageScanLockTx(fn func(tx *sql.Tx) error) error {
	if s.driver != "pgx" {
		s.imageScanMu.Lock()
		defer s.imageScanMu.Unlock()
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.driver == "pgx" {
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, imageScanPGLockKey); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadImageScan loads one persisted image scan row by (digest, platform).
func (s *Store) LoadImageScan(digest, platform string) (*storedImageScan, error) {
	row, err := scanStoredImageScanRow(s.DB.QueryRow(
		`SELECT `+imageScanSelectCols+` FROM mui_image_scans WHERE digest=$1 AND platform=$2`,
		digest, platform,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// LoadImageScansByKeys loads all existing mui_image_scans rows matching keys.
func (s *Store) LoadImageScansByKeys(keys []imageScanKey) (map[imageScanKey]storedImageScan, error) {
	out := make(map[imageScanKey]storedImageScan, len(keys))
	seen := make(map[imageScanKey]bool, len(keys))
	for _, k := range keys {
		if k.Digest == "" || k.Platform == "" || seen[k] {
			continue
		}
		seen[k] = true
		row, err := s.LoadImageScan(k.Digest, k.Platform)
		if err != nil {
			return nil, err
		}
		if row != nil {
			out[k] = *row
		}
	}
	return out, nil
}

// EnqueueImageScan ensures (digest, platform) is queued for scanning unless:
//   - a done result finished within the last 24 hours (cache hit),
//   - it is already queued or running, or
//   - a failed attempt finished within its backoff window (24 hours for
//     remote-not-found errors, 1 hour for other failures).
//
// It returns true when the row was newly transitioned to queued.
func (s *Store) EnqueueImageScan(digest, platform, imageRef string, now time.Time) (bool, error) {
	nowMs := now.UTC().UnixMilli()
	enqueued := false
	err := s.withImageScanLockTx(func(tx *sql.Tx) error {
		var status, errMsg string
		var finishedMs int64
		err := tx.QueryRow(
			`SELECT status,finished_at,error FROM mui_image_scans WHERE digest=$1 AND platform=$2`,
			digest, platform,
		).Scan(&status, &finishedMs, &errMsg)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			switch status {
			case shared.ImageScanStatusQueued, shared.ImageScanStatusRunning:
				return nil
			case shared.ImageScanStatusDone:
				if finishedMs > 0 && now.UTC().Sub(time.UnixMilli(finishedMs).UTC()) < imageScanCacheTTL {
					return nil
				}
				// Re-enqueuing an expired done scan: snapshot previous result so
				// servers keep evaluating and displaying it during the rescan.
				if _, err := tx.Exec(
					`UPDATE mui_image_scans
					 SET prev_result=result, prev_finished_at=finished_at, prev_db_updated_at=db_updated_at, prev_trivy_version=trivy_version,
					     image_ref=$1, status=$2, error='', queued_at=$3, started_at=0, finished_at=0, result=''
					 WHERE digest=$4 AND platform=$5`,
					imageRef, shared.ImageScanStatusQueued, nowMs, digest, platform,
				); err != nil {
					return err
				}
				enqueued = true
				return nil
			case shared.ImageScanStatusFailed:
				if finishedMs > 0 && now.UTC().Sub(time.UnixMilli(finishedMs).UTC()) < imageScanFailedBackoffForError(errMsg) {
					return nil
				}
			}
			if _, err := tx.Exec(
				`UPDATE mui_image_scans
				 SET prev_result='', prev_finished_at=0, prev_db_updated_at=0, prev_trivy_version='',
				     image_ref=$1, status=$2, error='', queued_at=$3, started_at=0, finished_at=0, result=''
				 WHERE digest=$4 AND platform=$5`,
				imageRef, shared.ImageScanStatusQueued, nowMs, digest, platform,
			); err != nil {
				return err
			}
			enqueued = true
			return nil
		}
		if _, err := tx.Exec(
			`INSERT INTO mui_image_scans(digest,platform,image_ref,status,error,queued_at,started_at,finished_at,attempts,trivy_version,db_updated_at,result)
			 VALUES($1,$2,$3,$4,'',$5,0,0,0,'',0,'')`,
			digest, platform, imageRef, shared.ImageScanStatusQueued, nowMs,
		); err != nil {
			return err
		}
		enqueued = true
		return nil
	})
	return enqueued, err
}

// RecordUnsupportedImageScan persists an unsupported scan record with its reason
// without enqueuing it for Trivy execution.
func (s *Store) RecordUnsupportedImageScan(digest, platform, imageRef, reason string, now time.Time) error {
	nowMs := now.UTC().UnixMilli()
	cleanErr := shared.SanitizeHealthField(reason, 240)
	cleanRef := shared.SanitizeHealthField(imageRef, 320)
	return s.withImageScanLockTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`INSERT INTO mui_image_scans(digest,platform,image_ref,status,error,queued_at,started_at,finished_at,attempts,trivy_version,db_updated_at,result)
			 VALUES($1,$2,$3,$4,$5,$6,0,$7,0,'',0,'')
			 ON CONFLICT(digest,platform) DO UPDATE SET
			   image_ref=excluded.image_ref,
			   status=excluded.status,
			   error=excluded.error,
			   finished_at=excluded.finished_at,
			   result=''
			 WHERE mui_image_scans.status IN ('unsupported','failed')`,
			digest, platform, cleanRef, shared.ImageScanStatusUnsupported, cleanErr, nowMs, nowMs,
		)
		return err
	})
}

// ResetRunningImageScansOnStartup resets any leftover running rows back to queued
// when the panel process starts up.
func (s *Store) ResetRunningImageScansOnStartup(now time.Time) (int64, error) {
	nowMs := now.UTC().UnixMilli()
	var affected int64
	err := s.withImageScanLockTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE mui_image_scans
			 SET status=$1, started_at=0, queued_at=CASE WHEN queued_at>0 THEN queued_at ELSE $2 END
			 WHERE status=$3`,
			shared.ImageScanStatusQueued, nowMs, shared.ImageScanStatusRunning,
		)
		if err != nil {
			return err
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	return affected, err
}

// ReclaimStaleRunningImageScans transitions any image scans that have been
// running for longer than 15 minutes to failed ("扫描超时或中断") and returns
// the reclaimed rows so callers can trigger server report writeback.
func (s *Store) ReclaimStaleRunningImageScans(now time.Time) ([]storedImageScan, error) {
	cutoffMs := now.UTC().Add(-imageScanRunningStaleAfter).UnixMilli()
	nowMs := now.UTC().UnixMilli()
	var reclaimed []storedImageScan
	err := s.withImageScanLockTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(
			`SELECT `+imageScanSelectCols+`
			 FROM mui_image_scans
			 WHERE status=$1 AND started_at>0 AND started_at<=$2`,
			shared.ImageScanStatusRunning, cutoffMs,
		)
		if err != nil {
			return err
		}
		for rows.Next() {
			r, err := scanStoredImageScanRow(rows)
			if err != nil {
				rows.Close()
				return err
			}
			reclaimed = append(reclaimed, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for i := range reclaimed {
			r := &reclaimed[i]
			res, err := tx.Exec(
				`UPDATE mui_image_scans
				 SET status=$1, error=$2, finished_at=$3,
				     prev_result='', prev_finished_at=0, prev_db_updated_at=0, prev_trivy_version=''
				 WHERE digest=$4 AND platform=$5 AND status=$6`,
				shared.ImageScanStatusFailed, "扫描超时或中断", nowMs,
				r.Digest, r.Platform, shared.ImageScanStatusRunning,
			)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				r.Status = shared.ImageScanStatusFailed
				r.Error = "扫描超时或中断"
				r.FinishedAt = time.UnixMilli(nowMs).UTC()
			}
		}
		return nil
	})
	return reclaimed, err
}

// ClaimNextImageScan atomically claims the oldest queued image scan if fewer
// than maxConcurrent scans are currently running. Safe across multiple panel
// instances (PostgreSQL advisory lock + conditional UPDATE) and SQLite.
func (s *Store) ClaimNextImageScan(now time.Time, maxConcurrent int) (*storedImageScan, error) {
	if maxConcurrent <= 0 {
		maxConcurrent = maxImageScanConcurrency
	}
	nowMs := now.UTC().UnixMilli()
	var claimed *storedImageScan
	err := s.withImageScanLockTx(func(tx *sql.Tx) error {
		var running int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM mui_image_scans WHERE status=$1`, shared.ImageScanStatusRunning).Scan(&running); err != nil {
			return err
		}
		if running >= maxConcurrent {
			return nil
		}
		row, err := scanStoredImageScanRow(tx.QueryRow(
			`SELECT `+imageScanSelectCols+`
			 FROM mui_image_scans
			 WHERE status=$1
			 ORDER BY queued_at ASC, digest ASC, platform ASC
			 LIMIT 1`,
			shared.ImageScanStatusQueued,
		))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		res, err := tx.Exec(
			`UPDATE mui_image_scans
			 SET status=$1, started_at=$2, attempts=attempts+1, error=''
			 WHERE digest=$3 AND platform=$4 AND status=$5`,
			shared.ImageScanStatusRunning, nowMs, row.Digest, row.Platform, shared.ImageScanStatusQueued,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		row.Status = shared.ImageScanStatusRunning
		row.StartedAt = time.UnixMilli(nowMs).UTC()
		row.Attempts++
		row.Error = ""
		claimed = &row
		return nil
	})
	return claimed, err
}

// CompleteImageScan marks a currently running image scan as done or failed.
// It returns true when the running row was updated.
func (s *Store) CompleteImageScan(
	digest, platform, status, errMsg, trivyVersion string,
	dbUpdatedAt time.Time,
	result *shared.HealthImageScanResult,
	now time.Time,
) (bool, error) {
	nowMs := now.UTC().UnixMilli()
	var dbMs int64
	if !dbUpdatedAt.IsZero() {
		dbMs = dbUpdatedAt.UTC().UnixMilli()
	}
	cleanErr := shared.SanitizeHealthField(errMsg, 240)
	cleanVer := shared.SanitizeHealthField(trivyVersion, 32)
	resultJSON := ""
	if status == shared.ImageScanStatusDone && result != nil {
		resultJSON = Marshal(result)
	}
	updated := false
	err := s.withImageScanLockTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE mui_image_scans
			 SET status=$1, error=$2, finished_at=$3, trivy_version=$4, db_updated_at=$5, result=$6,
			     prev_result='', prev_finished_at=0, prev_db_updated_at=0, prev_trivy_version=''
			 WHERE digest=$7 AND platform=$8 AND status=$9`,
			status, cleanErr, nowMs, cleanVer, dbMs, resultJSON,
			digest, platform, shared.ImageScanStatusRunning,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			updated = true
		}
		return nil
	})
	return updated, err
}

// ImageScanQueueStats returns active running/queued counts and the latest
// recorded Trivy version and DB update timestamp for the settings status panel.
func (s *Store) ImageScanQueueStats() (running int, queued int, latestTrivyVersion string, latestDBUpdatedAt time.Time, err error) {
	rows, err := s.DB.Query(`SELECT status, COUNT(*) FROM mui_image_scans WHERE status IN ($1,$2) GROUP BY status`,
		shared.ImageScanStatusRunning, shared.ImageScanStatusQueued)
	if err != nil {
		return 0, 0, "", time.Time{}, err
	}
	for rows.Next() {
		var st string
		var cnt int
		if err := rows.Scan(&st, &cnt); err != nil {
			rows.Close()
			return 0, 0, "", time.Time{}, err
		}
		switch st {
		case shared.ImageScanStatusRunning:
			running = cnt
		case shared.ImageScanStatusQueued:
			queued = cnt
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, "", time.Time{}, err
	}
	rows.Close()

	var ver string
	var dbMs int64
	err = s.DB.QueryRow(
		`SELECT trivy_version, db_updated_at FROM mui_image_scans
		 WHERE trivy_version<>'' OR db_updated_at>0
		 ORDER BY finished_at DESC LIMIT 1`,
	).Scan(&ver, &dbMs)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return running, queued, "", time.Time{}, err
	}
	if dbMs > 0 {
		latestDBUpdatedAt = time.UnixMilli(dbMs).UTC()
	}
	return running, queued, ver, latestDBUpdatedAt, nil
}
