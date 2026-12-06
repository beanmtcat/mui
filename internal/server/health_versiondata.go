package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"mui/internal/shared"
)

//go:embed versiondata/builtin.json
var builtinVersionDataRaw []byte

const (
	versionDataUserAgent        = "mui-panel"
	versionDataDefaultEOLBase   = "https://endoflife.date/api/v1/products"
	versionDataDefaultGitHubURL = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
	versionDataRequestTimeout   = 10 * time.Second
	versionDataTotalTimeout     = 60 * time.Second
	versionDataMaxConcurrency   = 3
	versionDataMaxRespBytes     = 1 << 20 // 1 MiB
	versionDataRefreshInterval  = 24 * time.Hour
	versionDataFailureBackoff   = 1 * time.Hour
	versionDataStaleThreshold   = 7 * 24 * time.Hour
	versionDataManualCooldown   = 1 * time.Minute
	versionDataMaxRedirects     = 5
	versionDataMaxVersionLen    = 32
	versionDataMinYear          = 1990
	versionDataMaxYearOffset    = 15
	versionDataMaxErrRunes      = 240
)

type trackedVersionProduct struct {
	Product string
	Label   string
	Source  string // "endoflife" | "github"
}

var trackedVersionProducts = []trackedVersionProduct{
	{Product: "ubuntu", Label: "Ubuntu", Source: "endoflife"},
	{Product: "debian", Label: "Debian", Source: "endoflife"},
	{Product: "alpine-linux", Label: "Alpine Linux", Source: "endoflife"},
	{Product: "postgresql", Label: "PostgreSQL", Source: "endoflife"},
	{Product: "mysql", Label: "MySQL", Source: "endoflife"},
	{Product: "mariadb", Label: "MariaDB", Source: "endoflife"},
	{Product: "redis", Label: "Redis", Source: "endoflife"},
	{Product: "nginx", Label: "nginx", Source: "endoflife"},
	{Product: "docker-engine", Label: "Docker Engine", Source: "endoflife"},
	{Product: "mongodb", Label: "MongoDB", Source: "endoflife"},
	{Product: "haproxy", Label: "HAProxy", Source: "endoflife"},
	{Product: "caddy", Label: "Caddy", Source: "endoflife"},
	{Product: "sing-box", Label: "sing-box", Source: "github"},
}

var versionTokenRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:[-._+~]?[0-9A-Za-z]+)*$`)

type versionCycle struct {
	Cycle             string `json:"cycle"`
	ReleaseDate       string `json:"releaseDate,omitempty"`
	EOLDate           string `json:"eolDate,omitempty"`
	EOL               *bool  `json:"eol,omitempty"`
	Latest            string `json:"latest,omitempty"`
	LatestReleaseDate string `json:"latestReleaseDate,omitempty"`
}

type productVersionData struct {
	Product           string         `json:"product"`
	Cycles            []versionCycle `json:"cycles,omitempty"`
	Latest            string         `json:"latest,omitempty"`
	LatestReleaseDate string         `json:"latestReleaseDate,omitempty"`
}

type builtinVersionDataFile struct {
	GeneratedAt string                        `json:"generatedAt"`
	Products    map[string]productVersionData `json:"products"`
}

type storedVersionDataRow struct {
	Product   string
	FetchedAt time.Time
	Data      *productVersionData
	Error     string
	ErrorAt   time.Time
}

type resolvedVersionProduct struct {
	Product     string
	Source      string // "cache" | "builtin"
	FetchedAt   time.Time
	UpdatedDate string
	Data        productVersionData
}

type versionDataSnapshot struct {
	BuiltinGeneratedAt string
	Products           map[string]resolvedVersionProduct
	CachedRows         map[string]storedVersionDataRow
}

var (
	builtinVersionDataOnce sync.Once
	builtinVersionData     builtinVersionDataFile
)

func loadBuiltinVersionData() builtinVersionDataFile {
	builtinVersionDataOnce.Do(func() {
		var parsed builtinVersionDataFile
		if err := json.Unmarshal(builtinVersionDataRaw, &parsed); err != nil {
			log.Printf("health versiondata: parse embedded builtin.json: %v", err)
			return
		}
		if parsed.Products == nil {
			parsed.Products = map[string]productVersionData{}
		}
		builtinVersionData = parsed
	})
	return builtinVersionData
}

func validateVersionString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > versionDataMaxVersionLen {
		return "", false
	}
	if !versionTokenRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func validateVersionDate(raw string, now time.Time) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return "", false
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Format("2006-01-02") != s {
		return "", false
	}
	maxYear := now.UTC().Year() + versionDataMaxYearOffset
	if t.Year() < versionDataMinYear || t.Year() > maxYear {
		return "", false
	}
	return s, true
}

func parseEndoflifeV1Response(product string, raw []byte, now time.Time) (productVersionData, error) {
	var envelope struct {
		Result struct {
			Name     string `json:"name"`
			Releases []struct {
				Name        string  `json:"name"`
				ReleaseDate *string `json:"releaseDate"`
				IsEOL       *bool   `json:"isEol"`
				EOLFrom     *string `json:"eolFrom"`
				Latest      *struct {
					Name string  `json:"name"`
					Date *string `json:"date"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return productVersionData{}, fmt.Errorf("invalid JSON: %w", err)
	}
	if len(envelope.Result.Releases) == 0 {
		return productVersionData{}, errors.New("no releases in response")
	}

	cycles := make([]versionCycle, 0, len(envelope.Result.Releases))
	for _, r := range envelope.Result.Releases {
		cycleName, ok := validateVersionString(r.Name)
		if !ok {
			continue
		}
		item := versionCycle{Cycle: cycleName}

		if r.ReleaseDate != nil && strings.TrimSpace(*r.ReleaseDate) != "" {
			d, ok := validateVersionDate(*r.ReleaseDate, now)
			if !ok {
				continue
			}
			item.ReleaseDate = d
		}
		if r.EOLFrom != nil && strings.TrimSpace(*r.EOLFrom) != "" {
			d, ok := validateVersionDate(*r.EOLFrom, now)
			if !ok {
				continue
			}
			item.EOLDate = d
		} else if r.IsEOL != nil {
			b := *r.IsEOL
			item.EOL = &b
		}
		if r.Latest != nil {
			if strings.TrimSpace(r.Latest.Name) != "" {
				lat, ok := validateVersionString(r.Latest.Name)
				if !ok {
					continue
				}
				item.Latest = lat
			}
			if r.Latest.Date != nil && strings.TrimSpace(*r.Latest.Date) != "" {
				d, ok := validateVersionDate(*r.Latest.Date, now)
				if !ok {
					continue
				}
				item.LatestReleaseDate = d
			}
		}
		cycles = append(cycles, item)
	}
	if len(cycles) == 0 {
		return productVersionData{}, errors.New("no valid release cycles after validation")
	}
	return productVersionData{
		Product: product,
		Cycles:  cycles,
	}, nil
}

func parseGitHubSingBoxRelease(raw []byte, now time.Time) (productVersionData, error) {
	var rel struct {
		TagName     string `json:"tag_name"`
		Draft       bool   `json:"draft"`
		Prerelease  bool   `json:"prerelease"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.Unmarshal(raw, &rel); err != nil {
		return productVersionData{}, fmt.Errorf("invalid JSON: %w", err)
	}
	if rel.Draft || rel.Prerelease {
		return productVersionData{}, errors.New("latest release is draft or prerelease")
	}
	verRaw := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	ver, ok := validateVersionString(verRaw)
	if !ok {
		return productVersionData{}, fmt.Errorf("invalid sing-box version %q", shared.SanitizeHealthField(rel.TagName, 32))
	}
	var pubDate string
	if rawPub := strings.TrimSpace(rel.PublishedAt); rawPub != "" {
		if len(rawPub) >= 10 {
			d, ok := validateVersionDate(rawPub[:10], now)
			if !ok {
				return productVersionData{}, errors.New("invalid sing-box release date")
			}
			pubDate = d
		} else {
			return productVersionData{}, errors.New("invalid sing-box release date")
		}
	}
	return productVersionData{
		Product:           "sing-box",
		Latest:            ver,
		LatestReleaseDate: pubDate,
	}, nil
}

// versionDataFetcher performs strictly bounded HTTPS fetches against
// endoflife.date and api.github.com only.
type versionDataFetcher struct {
	client       *http.Client
	eolBaseURL   string
	githubURL    string
	allowedHosts map[string]bool
}

func newDefaultVersionDataFetcher() *versionDataFetcher {
	allowed := map[string]bool{
		"endoflife.date": true,
		"api.github.com": true,
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	f := &versionDataFetcher{
		eolBaseURL:   versionDataDefaultEOLBase,
		githubURL:    versionDataDefaultGitHubURL,
		allowedHosts: allowed,
	}
	f.client = &http.Client{
		Transport:     transport,
		Timeout:       versionDataRequestTimeout,
		CheckRedirect: f.checkRedirect,
	}
	return f
}

func canonicalHTTPSHost(u *url.URL) string {
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	port := strings.TrimSpace(u.Port())
	if port == "" || port == "443" {
		return host
	}
	return host + ":" + port
}

func (f *versionDataFetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= versionDataMaxRedirects {
		return errors.New("too many redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("redirect to non-HTTPS scheme %q refused", req.URL.Scheme)
	}
	host := canonicalHTTPSHost(req.URL)
	if !f.allowedHosts[host] {
		return fmt.Errorf("redirect to disallowed host %q refused", host)
	}
	if len(via) > 0 {
		origHost := canonicalHTTPSHost(via[0].URL)
		if host != origHost {
			return fmt.Errorf("cross-host redirect %q -> %q refused", origHost, host)
		}
	}
	req.Header.Set("User-Agent", versionDataUserAgent)
	return nil
}

func (f *versionDataFetcher) fetchURL(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return nil, fmt.Errorf("non-HTTPS scheme %q refused", parsed.Scheme)
	}
	host := canonicalHTTPSHost(parsed)
	if !f.allowedHosts[host] {
		return nil, fmt.Errorf("host %q not in allowlist", host)
	}

	reqCtx, cancel := context.WithTimeout(ctx, versionDataRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", versionDataUserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, versionDataMaxRespBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > versionDataMaxRespBytes {
		return nil, errors.New("response exceeds 1 MB limit")
	}
	return body, nil
}

func (f *versionDataFetcher) fetchProduct(ctx context.Context, prod trackedVersionProduct, now time.Time) (productVersionData, error) {
	if prod.Source == "github" {
		body, err := f.fetchURL(ctx, f.githubURL)
		if err != nil {
			return productVersionData{}, err
		}
		return parseGitHubSingBoxRelease(body, now)
	}
	endpoint := strings.TrimRight(f.eolBaseURL, "/") + "/" + url.PathEscape(prod.Product)
	body, err := f.fetchURL(ctx, endpoint)
	if err != nil {
		return productVersionData{}, err
	}
	return parseEndoflifeV1Response(prod.Product, body, now)
}

// Store methods for mui_version_data (SQLite & PostgreSQL compatible).

func (s *Store) LoadAllVersionData() (map[string]storedVersionDataRow, error) {
	rows, err := s.DB.Query(`SELECT product,fetched_at,data,error,error_at FROM mui_version_data`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedVersionDataRow{}
	for rows.Next() {
		var product, dataRaw, errMsg string
		var fetchedMs, errMs int64
		if err := rows.Scan(&product, &fetchedMs, &dataRaw, &errMsg, &errMs); err != nil {
			return nil, err
		}
		row := storedVersionDataRow{
			Product: product,
			Error:   errMsg,
		}
		if fetchedMs > 0 {
			row.FetchedAt = time.UnixMilli(fetchedMs).UTC()
		}
		if errMs > 0 {
			row.ErrorAt = time.UnixMilli(errMs).UTC()
		}
		if strings.TrimSpace(dataRaw) != "" {
			var parsed productVersionData
			if json.Unmarshal([]byte(dataRaw), &parsed) == nil {
				row.Data = &parsed
			}
		}
		out[product] = row
	}
	return out, rows.Err()
}

func (s *Store) SaveVersionDataSuccess(product string, fetchedAt time.Time, data productVersionData) error {
	_, err := s.DB.Exec(
		`INSERT INTO mui_version_data(product,fetched_at,data,error,error_at)
		 VALUES($1,$2,$3,'',0)
		 ON CONFLICT(product) DO UPDATE SET
		   fetched_at=excluded.fetched_at,
		   data=excluded.data,
		   error='',
		   error_at=0`,
		product, fetchedAt.UTC().UnixMilli(), Marshal(data),
	)
	return err
}

func (s *Store) SaveVersionDataError(product string, errMsg string, errorAt time.Time) error {
	cleanErr := shared.SanitizeHealthField(errMsg, versionDataMaxErrRunes)
	if cleanErr == "" {
		cleanErr = "fetch failed"
	}
	_, err := s.DB.Exec(
		`INSERT INTO mui_version_data(product,fetched_at,data,error,error_at)
		 VALUES($1,0,'',$2,$3)
		 ON CONFLICT(product) DO UPDATE SET
		   error=excluded.error,
		   error_at=excluded.error_at`,
		product, cleanErr, errorAt.UTC().UnixMilli(),
	)
	return err
}

// loadVersionDataSnapshot builds an offline-only snapshot from mui_version_data
// cache merged with embedded builtin.json (priority: cache > builtin).
// It NEVER initiates any network request.
func (a *App) loadVersionDataSnapshot() *versionDataSnapshot {
	builtin := loadBuiltinVersionData()
	cached, err := a.Store.LoadAllVersionData()
	if err != nil {
		log.Printf("health load version data cache: %v", err)
		cached = map[string]storedVersionDataRow{}
	}
	return buildVersionDataSnapshot(cached, builtin)
}

func buildVersionDataSnapshot(cached map[string]storedVersionDataRow, builtin builtinVersionDataFile) *versionDataSnapshot {
	snap := &versionDataSnapshot{
		BuiltinGeneratedAt: builtin.GeneratedAt,
		Products:           map[string]resolvedVersionProduct{},
		CachedRows:         cached,
	}
	for _, spec := range trackedVersionProducts {
		if row, ok := cached[spec.Product]; ok && !row.FetchedAt.IsZero() && row.Data != nil && productDataUsable(spec, *row.Data) {
			snap.Products[spec.Product] = resolvedVersionProduct{
				Product:     spec.Product,
				Source:      "cache",
				FetchedAt:   row.FetchedAt,
				UpdatedDate: row.FetchedAt.UTC().Format("2006-01-02"),
				Data:        *row.Data,
			}
			continue
		}
		if b, ok := builtin.Products[spec.Product]; ok && productDataUsable(spec, b) {
			snap.Products[spec.Product] = resolvedVersionProduct{
				Product:     spec.Product,
				Source:      "builtin",
				UpdatedDate: builtin.GeneratedAt,
				Data:        b,
			}
		}
	}
	return snap
}

func productDataUsable(spec trackedVersionProduct, data productVersionData) bool {
	if spec.Source == "github" {
		return strings.TrimSpace(data.Latest) != ""
	}
	return len(data.Cycles) > 0
}

func (s *versionDataSnapshot) getProduct(product string) (resolvedVersionProduct, bool) {
	if s == nil {
		return resolvedVersionProduct{}, false
	}
	p, ok := s.Products[product]
	return p, ok
}

// stalenessForProducts reports whether any of the consulted products is backed
// by embedded built-in data or by a cache row older than 7 days, returning the
// oldest applicable update date (YYYY-MM-DD).
func (s *versionDataSnapshot) stalenessForProducts(products []string, now time.Time) (bool, string) {
	if s == nil {
		b := loadBuiltinVersionData()
		return true, b.GeneratedAt
	}
	checkList := products
	if len(checkList) == 0 {
		// Fall back to checking core OS/app products when a report has no matched products.
		checkList = make([]string, 0, len(trackedVersionProducts))
		for _, spec := range trackedVersionProducts {
			if spec.Source == "endoflife" {
				checkList = append(checkList, spec.Product)
			}
		}
	}
	stale := false
	oldestDate := ""
	recordDate := func(d string) {
		if d == "" {
			return
		}
		if oldestDate == "" || d < oldestDate {
			oldestDate = d
		}
	}
	for _, prod := range checkList {
		rp, ok := s.Products[prod]
		if !ok {
			stale = true
			recordDate(s.BuiltinGeneratedAt)
			continue
		}
		if rp.Source == "builtin" {
			stale = true
			recordDate(rp.UpdatedDate)
			continue
		}
		if rp.FetchedAt.IsZero() || now.UTC().Sub(rp.FetchedAt) > versionDataStaleThreshold {
			stale = true
			recordDate(rp.UpdatedDate)
		}
	}
	if stale && oldestDate == "" {
		oldestDate = s.BuiltinGeneratedAt
	}
	return stale, oldestDate
}

func (a *App) versionDataStatus(now time.Time, started bool, cooldownSec int) shared.HealthVersionDataStatus {
	cfg, err := a.Store.loadHealthSettings()
	if err != nil {
		cfg = defaultHealthSettings()
	}
	snap := a.loadVersionDataSnapshot()

	a.versionDataMu.Lock()
	refreshing := a.versionDataRefreshing
	a.versionDataMu.Unlock()

	products := make([]shared.HealthVersionDataProductStatus, 0, len(trackedVersionProducts))
	for _, spec := range trackedVersionProducts {
		st := shared.HealthVersionDataProductStatus{
			Product: spec.Product,
			Label:   spec.Label,
			Source:  "missing",
		}
		if rp, ok := snap.Products[spec.Product]; ok {
			st.Source = rp.Source
			if rp.Source == "cache" && !rp.FetchedAt.IsZero() {
				t := rp.FetchedAt
				st.FetchedAt = &t
			}
		}
		if row, ok := snap.CachedRows[spec.Product]; ok {
			if !row.FetchedAt.IsZero() && st.FetchedAt == nil {
				t := row.FetchedAt
				st.FetchedAt = &t
			}
			if row.Error != "" {
				st.Error = row.Error
				if !row.ErrorAt.IsZero() {
					t := row.ErrorAt
					st.ErrorAt = &t
				}
			}
			if cfg.FetchVersionData {
				if rem, inBackoff := versionDataProductBackoffRemaining(row, now); inBackoff {
					retryAt := row.ErrorAt.UTC().Add(versionDataFailureBackoff)
					st.RetryAt = &retryAt
					sec := int((rem + time.Second - 1) / time.Second)
					if sec < 1 {
						sec = 1
					}
					st.RetryAfterSeconds = sec
				}
			}
		}
		products = append(products, st)
	}

	return shared.HealthVersionDataStatus{
		Enabled:            cfg.FetchVersionData,
		Refreshing:         refreshing,
		Started:            started,
		CooldownSeconds:    cooldownSec,
		BuiltinGeneratedAt: snap.BuiltinGeneratedAt,
		Products:           products,
	}
}

func (a *App) getVersionDataFetcher() *versionDataFetcher {
	a.versionDataMu.Lock()
	defer a.versionDataMu.Unlock()
	if a.versionDataFetcher == nil {
		a.versionDataFetcher = newDefaultVersionDataFetcher()
	}
	return a.versionDataFetcher
}

// versionDataProductBackoffRemaining reports whether a product is in the
// 1-hour failure backoff window: error_at is within 1 hour of now and strictly
// newer than fetched_at (meaning the latest attempt failed).
func versionDataProductBackoffRemaining(row storedVersionDataRow, now time.Time) (time.Duration, bool) {
	if row.ErrorAt.IsZero() {
		return 0, false
	}
	if !row.FetchedAt.IsZero() && !row.ErrorAt.After(row.FetchedAt) {
		return 0, false
	}
	elapsed := now.UTC().Sub(row.ErrorAt.UTC())
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= versionDataFailureBackoff {
		return 0, false
	}
	return versionDataFailureBackoff - elapsed, true
}

// selectVersionDataPrefetchProducts returns only the tracked products that need
// an automatic prefetch right now: cache missing/unusable or older than 24h,
// excluding any product currently inside its 1-hour failure backoff window.
func selectVersionDataPrefetchProducts(cached map[string]storedVersionDataRow, now time.Time) []trackedVersionProduct {
	var due []trackedVersionProduct
	for _, spec := range trackedVersionProducts {
		row, ok := cached[spec.Product]
		needsRefresh := !ok || row.FetchedAt.IsZero() || row.Data == nil || !productDataUsable(spec, *row.Data) || now.UTC().Sub(row.FetchedAt.UTC()) >= versionDataRefreshInterval
		if !needsRefresh {
			continue
		}
		if _, inBackoff := versionDataProductBackoffRemaining(row, now); inBackoff {
			continue
		}
		due = append(due, spec)
	}
	return due
}

// maybePrefetchVersionData checks whether online fetching is enabled and any
// eligible tracked product (cache missing or older than 24h, and not in 1-hour
// failure backoff) needs refreshing, and if so launches a single non-blocking
// background refresh for only those products. Called from queueHealthScan so
// evaluation in /agent/health never performs network I/O.
func (a *App) maybePrefetchVersionData() {
	cfg, err := a.Store.loadHealthSettings()
	if err != nil || !cfg.FetchVersionData {
		return
	}
	now := a.healthClockNow()
	cached, err := a.Store.LoadAllVersionData()
	if err != nil {
		log.Printf("health versiondata prefetch check: %v", err)
		return
	}
	due := selectVersionDataPrefetchProducts(cached, now)
	if len(due) == 0 {
		return
	}
	a.startVersionDataRefresh(false, due)
}

// startVersionDataRefresh launches at most one concurrent background refresh.
// When manual is true, enforces the 1-minute cooldown between manual triggers
// and refreshes all tracked products regardless of failure backoff.
func (a *App) startVersionDataRefresh(manual bool, targets []trackedVersionProduct) (started bool, cooldownSec int) {
	if manual {
		targets = trackedVersionProducts
	}
	if len(targets) == 0 {
		return false, 0
	}
	list := append([]trackedVersionProduct(nil), targets...)

	now := a.healthClockNow()
	a.versionDataMu.Lock()
	if a.versionDataRefreshing {
		a.versionDataMu.Unlock()
		return false, 0
	}
	if manual && !a.versionDataLastManual.IsZero() {
		elapsed := now.Sub(a.versionDataLastManual)
		if elapsed < versionDataManualCooldown {
			rem := int((versionDataManualCooldown - elapsed + time.Second - 1) / time.Second)
			if rem < 1 {
				rem = 1
			}
			a.versionDataMu.Unlock()
			return false, rem
		}
		a.versionDataLastManual = now
	} else if manual {
		a.versionDataLastManual = now
	}
	a.versionDataRefreshing = true
	done := make(chan struct{})
	a.versionDataDone = done
	a.versionDataMu.Unlock()

	go func() {
		defer func() {
			a.versionDataMu.Lock()
			a.versionDataRefreshing = false
			close(done)
			a.versionDataMu.Unlock()
		}()
		a.runVersionDataRefreshProducts(list)
	}()
	return true, 0
}

func (a *App) runVersionDataRefresh() {
	a.runVersionDataRefreshProducts(trackedVersionProducts)
}

func (a *App) runVersionDataRefreshProducts(targets []trackedVersionProduct) {
	if len(targets) == 0 {
		return
	}
	// Re-check setting right before making any network request.
	cfg, err := a.Store.loadHealthSettings()
	if err != nil || !cfg.FetchVersionData {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), versionDataTotalTimeout)
	defer cancel()

	fetcher := a.getVersionDataFetcher()
	fetchFn := a.versionDataFetchFn
	sem := make(chan struct{}, versionDataMaxConcurrency)
	var wg sync.WaitGroup

	for _, spec := range targets {
		spec := spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				_ = a.Store.SaveVersionDataError(spec.Product, ctx.Err().Error(), a.healthClockNow())
				return
			}
			now := a.healthClockNow()
			var data productVersionData
			var ferr error
			if fetchFn != nil {
				data, ferr = fetchFn(ctx, spec, now)
			} else {
				data, ferr = fetcher.fetchProduct(ctx, spec, now)
			}
			if ferr != nil {
				if serr := a.Store.SaveVersionDataError(spec.Product, ferr.Error(), a.healthClockNow()); serr != nil {
					log.Printf("health versiondata save error %s: %v", spec.Product, serr)
				}
				return
			}
			if serr := a.Store.SaveVersionDataSuccess(spec.Product, a.healthClockNow(), data); serr != nil {
				log.Printf("health versiondata save success %s: %v", spec.Product, serr)
			}
		}()
	}
	wg.Wait()
}

func (a *App) waitVersionDataRefresh() {
	a.versionDataMu.Lock()
	done := a.versionDataDone
	a.versionDataMu.Unlock()
	if done != nil {
		<-done
	}
}

// healthVersionDataRefresh handles POST /api/settings/health/version-data/refresh.
func (a *App) healthVersionDataRefresh(w http.ResponseWriter, r *http.Request) {
	cfg, err := a.Store.loadHealthSettings()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if !cfg.FetchVersionData {
		errorJSON(w, http.StatusBadRequest, "在线获取版本数据已关闭，请先开启后再刷新")
		return
	}
	started, cooldownSec := a.startVersionDataRefresh(true, trackedVersionProducts)
	if started {
		a.auditRequest(r, "settings.health.version_data.refresh", "mui_version_data", "triggered")
	}
	status := a.versionDataStatus(a.healthClockNow(), started, cooldownSec)
	code := http.StatusOK
	if started {
		code = http.StatusAccepted
	}
	writeJSON(w, code, status)
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := append([]string(nil), in...)
	slices.Sort(cp)
	return slices.Compact(cp)
}
