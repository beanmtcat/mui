package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"mui/internal/server"
)

// Docker stops a container with SIGTERM and kills it 10s later (compose has no
// stop_grace_period). Keep HTTP draining well under that so the final
// FlushAllMonitorBuckets still runs even while agents hold long core downloads.
const httpShutdownTimeout = 5 * time.Second

func main() {
	if err := loadDotEnv(".env"); err != nil {
		log.Fatal(err)
	}
	if err := resolveSecretFiles(); err != nil {
		log.Fatal(err)
	}
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			log.Fatalf("invalid TZ %q: %v", tz, err)
		}
		time.Local = loc
	}
	log.Printf("timezone: %s", time.Local.String())
	dsn, err := databaseDSN()
	if err != nil {
		log.Fatal(err)
	}
	store, err := server.NewStore(dsn, os.Getenv("MUI_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	defer store.DB.Close()
	publicURL := os.Getenv("MUI_PUBLIC_URL")
	if publicURL == "" {
		publicURL = "http://127.0.0.1:8080"
	}
	app, err := server.NewApp(store, publicURL)
	if err != nil {
		log.Fatal(err)
	}
	app.StartImageScanStartupCleanup()
	api := app.Handler()
	address := os.Getenv("MUI_LISTEN")
	if address == "" {
		address = ":8080"
	}
	retention := 90
	if v := os.Getenv("MUI_TRAFFIC_RETENTION_DAYS"); v != "" {
		if retention, err = strconv.Atoi(v); err != nil || retention < 0 {
			log.Fatal("MUI_TRAFFIC_RETENTION_DAYS must be a non-negative number of days")
		}
	}
	// The dashboard's monthly figure is computed from raw samples.
	if retention > 0 && retention < 32 {
		retention = 32
	}
	go func() {
		for {
			if retention > 0 {
				cutoff := time.Now().AddDate(0, 0, -retention)
				if err := store.PruneTraffic(cutoff); err != nil {
					log.Println("traffic pruning:", err)
				}
				if err := store.PruneAudit(cutoff); err != nil {
					log.Println("audit pruning:", err)
				}
				if err := store.PruneOperations(cutoff); err != nil {
					log.Println("operations pruning:", err)
				}
				if err := store.PruneAlertState(cutoff); err != nil {
					log.Println("alert state pruning:", err)
				}
				if err := store.PruneMonitorHours(cutoff); err != nil {
					log.Println("monitor hours pruning:", err)
				}
				if err := store.PruneIDSEvents(cutoff); err != nil {
					log.Println("ids events pruning:", err)
				}
			}
			now := time.Now()
			if err := store.PruneIDSSSHFails(now.Add(-48 * time.Hour)); err != nil {
				log.Println("ids ssh fails pruning:", err)
			}
			if err := store.PruneMonitorMinutes(now.UTC().Truncate(time.Hour).Add(-72 * time.Hour)); err != nil {
				log.Println("monitor minutes pruning:", err)
			}
			if err := store.PrunePingMinutes(now.Add(-7 * 24 * time.Hour)); err != nil {
				log.Println("ping minutes pruning:", err)
			}
			if err := store.PruneServerCycleTraffic(now); err != nil {
				log.Println("server cycle traffic pruning:", err)
			}
			if err := store.PruneSessions(now); err != nil {
				log.Println("session pruning:", err)
			}
			if err := store.PruneHealthScanQueue(now.Add(-7 * 24 * time.Hour)); err != nil {
				log.Println("health scan queue pruning:", err)
			}
			time.Sleep(6 * time.Hour)
		}
	}()
	// One-time idempotent backfill of current cycle traffic on first startup after upgrade.
	go func() {
		if err := store.EnsureCycleTrafficBackfill(time.Now()); err != nil {
			log.Println("cycle traffic backfill:", err)
		}
	}()
	// Roll up completed minute buckets into hourly monitor history.
	// The first pass after startup covers 72h (matching minute retention) to fill
	// any downtime gaps; subsequent hourly passes only cover the last 3h.
	go func() {
		startup := true
		for {
			var err error
			if startup {
				err = store.RollupMonitorHoursStartup(time.Now())
				if err == nil {
					startup = false
				}
			} else {
				err = store.RollupMonitorHours(time.Now())
			}
			if err != nil {
				log.Println("monitor hourly rollup:", err)
			}
			time.Sleep(time.Hour)
		}
	}()
	// Unconfirmed upgrades must not wait for an administrator to open the
	// operations page: expire them in the background. Also flush completed
	// monitor minute buckets so servers that go silent still persist their last minute.
	go func() {
		for {
			app.FlushMonitorBuckets(time.Now())
			app.FlushRelayDownstream()
			if err := app.ExpireRelayOverrides(); err != nil {
				log.Println("expire relay overrides:", err)
			}
			if err := app.ExpireUpgrades(); err != nil {
				log.Println("expire upgrades:", err)
			}
			time.Sleep(time.Minute)
		}
	}()
	// Stateful Telegram alerts (server offline/recovery, certificate & subscription expiry).
	go func() {
		for {
			app.EvaluateAlerts()
			app.FlushRelayAlerts(time.Now())
			time.Sleep(30 * time.Second)
		}
	}()
	// Certificate expiry alerts, on the pruning schedule.
	go func() {
		for {
			app.CheckExpiringCertificates()
			time.Sleep(6 * time.Hour)
		}
	}()
	// Dequeue batch health scans (up to 5 concurrent across all servers).
	go func() {
		for {
			app.ProcessHealthScanQueue()
			time.Sleep(5 * time.Second)
		}
	}()
	cert, key := os.Getenv("MUI_TLS_CERT"), os.Getenv("MUI_TLS_KEY")
	if (cert == "") != (key == "") {
		log.Fatal("MUI_TLS_CERT and MUI_TLS_KEY must be set together")
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	go app.StartImageScanWorker(sigCtx)

	errCh := make(chan error, 2)
	var statusHTTP *http.Server
	if statusAddr := strings.TrimSpace(os.Getenv("MUI_STATUS_LISTEN")); statusAddr != "" {
		statusHTTP = &http.Server{
			Addr:              statusAddr,
			Handler:           app.StatusHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       time.Minute,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    1 << 20,
		}
		go func() {
			fmt.Println("mui status listening on", statusAddr)
			if err := statusHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("status server: %w", err)
			}
		}()
	}
	serverHTTP := &http.Server{Addr: address, Handler: api, ReadHeaderTimeout: 10 * time.Second,
		// Request bodies are small JSON documents. There is deliberately no write
		// timeout: agents download a 100 MB core over whatever link they have.
		ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20}
	go func() {
		var err error
		if cert != "" {
			fmt.Println("mui listening with TLS on", address)
			err = serverHTTP.ListenAndServeTLS(cert, key)
		} else {
			fmt.Println("mui listening on", address, "(plain HTTP; put a TLS-terminating proxy in front)")
			err = serverHTTP.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var fatalErr error
	select {
	case fatalErr = <-errCh:
	case <-sigCtx.Done():
		log.Println("mui shutting down...")
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancelShutdown()
	if err := serverHTTP.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Println("http shutdown:", err)
	}
	if statusHTTP != nil {
		if err := statusHTTP.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Println("status http shutdown:", err)
		}
	}
	app.FlushAllMonitorBuckets()
	app.FlushRelayDownstream()
	if fatalErr != nil {
		log.Fatal(fatalErr)
	}
}
