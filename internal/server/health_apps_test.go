package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestPinnedSingBoxVersionMatchesBuildScripts(t *testing.T) {
	buildScript, err := os.ReadFile(filepath.Join("..", "..", "deploy", "build-agent.sh"))
	if err != nil {
		t.Fatalf("read deploy/build-agent.sh: %v", err)
	}
	m1 := regexp.MustCompile(`core_version="\$\{2:-v([0-9]+\.[0-9]+\.[0-9]+)\}"`).FindSubmatch(buildScript)
	if len(m1) != 2 {
		t.Fatalf("could not locate default core_version in deploy/build-agent.sh")
	}
	if got := string(m1[1]); got != shared.PinnedSingBoxVersion {
		t.Fatalf("deploy/build-agent.sh default sing-box version %q != shared.PinnedSingBoxVersion %q", got, shared.PinnedSingBoxVersion)
	}

	dockerfile, err := os.ReadFile(filepath.Join("..", "..", "deploy", "Agent.Dockerfile"))
	if err != nil {
		t.Fatalf("read deploy/Agent.Dockerfile: %v", err)
	}
	m2 := regexp.MustCompile(`ARG SING_BOX_VERSION=v([0-9]+\.[0-9]+\.[0-9]+)`).FindSubmatch(dockerfile)
	if len(m2) != 2 {
		t.Fatalf("could not locate ARG SING_BOX_VERSION in deploy/Agent.Dockerfile")
	}
	if got := string(m2[1]); got != shared.PinnedSingBoxVersion {
		t.Fatalf("deploy/Agent.Dockerfile SING_BOX_VERSION %q != shared.PinnedSingBoxVersion %q", got, shared.PinnedSingBoxVersion)
	}
}

func TestHealthRulesPhaseB2PassFailAndOldFormatNA(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	freshImg := now.Add(-30 * 24 * time.Hour)
	staleImg := now.Add(-210 * 24 * time.Hour)

	// 1. Old-format report (Apps == nil && Docker == nil): ALL 8 new checks MUST be NA with agentUpgradeRequiredSummary().
	oldFacts := shared.HealthFacts{OSFamily: "ubuntu"}
	oldCtx := healthEvalContext{Server: shared.Server{CoreVersion: "1.12.0"}, Now: now}
	oldChecks := []shared.HealthCheckResult{
		evalAppSingBox(oldFacts, oldCtx),
		evalAppRedisNoAuth(oldFacts),
		evalDockerPrivileged(oldFacts),
		evalDockerHostRoot(oldFacts),
		evalDockerStaleImage(oldFacts, oldCtx),
		evalDockerLatestTag(oldFacts),
		evalAppUnmanaged(oldFacts),
		evalPkgUpdateAvailable(oldFacts),
	}
	for _, c := range oldChecks {
		if c.Status != shared.HealthStatusNA || c.Summary != agentUpgradeRequiredSummary() {
			t.Fatalf("old-format check %s: want na/%q, got %s/%q", c.ID, agentUpgradeRequiredSummary(), c.Status, c.Summary)
		}
		if !isKnownHealthCheckID(c.ID) {
			t.Fatalf("check %s missing from isKnownHealthCheckID", c.ID)
		}
	}

	// 2. app.singbox: pass, fail (low), NA (empty), unknown (unparseable).
	appsPresent := shared.HealthFacts{Apps: &shared.HealthAppsFacts{}}
	if r := evalAppSingBox(appsPresent, healthEvalContext{Server: shared.Server{CoreVersion: shared.PinnedSingBoxVersion}, Now: now}); r.Status != shared.HealthStatusPass {
		t.Fatalf("app.singbox equal: want pass, got %+v", r)
	}
	if r := evalAppSingBox(appsPresent, healthEvalContext{Server: shared.Server{CoreVersion: "1.12.4"}, Now: now}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
		t.Fatalf("app.singbox older: want fail/low, got %+v", r)
	}
	if r := evalAppSingBox(appsPresent, healthEvalContext{Server: shared.Server{CoreVersion: ""}, Now: now}); r.Status != shared.HealthStatusNA {
		t.Fatalf("app.singbox empty: want na, got %+v", r)
	}
	if r := evalAppSingBox(appsPresent, healthEvalContext{Server: shared.Server{CoreVersion: "custom-dev-build"}, Now: now}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("app.singbox unparseable: want unknown, got %+v", r)
	}

	// 3. app.redis_noauth: pass, loopback -> medium, external host -> critical, Docker 0.0.0.0 -> critical (+ UFW bypass note).
	if r := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{Port: 6379, ConnectAddr: "127.0.0.1", ListenAddr: "127.0.0.1", Result: shared.RedisAuthRequired}},
	}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("redis auth required: want pass, got %+v", r)
	}
	if r := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{Port: 6379, ConnectAddr: "127.0.0.1", ListenAddr: "127.0.0.1", Result: shared.RedisAuthNone}},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium {
		t.Fatalf("redis loopback noauth: want fail/medium, got %+v", r)
	}
	if r := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{Port: 6379, ConnectAddr: "127.0.0.1", ListenAddr: "0.0.0.0", Result: shared.RedisAuthNone}},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical {
		t.Fatalf("redis 0.0.0.0 noauth: want fail/critical, got %+v", r)
	}
	if r := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{Port: 6379, ConnectAddr: "127.0.0.1", ListenAddr: "0.0.0.0", ContainerName: "redis-cache", Result: shared.RedisAuthNone}},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityCritical || !strings.Contains(r.Actual, "UFW") {
		t.Fatalf("docker redis 0.0.0.0 noauth: want fail/critical mentioning UFW bypass, got %+v", r)
	}

	// 4. Docker absent -> NA for all 4 docker.* checks.
	noDocker := shared.HealthFacts{Docker: &shared.HealthDockerFacts{DockerPresent: false}}
	for _, r := range []shared.HealthCheckResult{
		evalDockerPrivileged(noDocker),
		evalDockerHostRoot(noDocker),
		evalDockerStaleImage(noDocker, oldCtx),
		evalDockerLatestTag(noDocker),
	} {
		if r.Status != shared.HealthStatusNA {
			t.Fatalf("%s with DockerPresent=false: want na, got %+v", r.ID, r)
		}
	}

	// 5. Docker clean pass vs fail checks.
	cleanDocker := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Version:       "27.4.1",
			Containers: []shared.HealthDockerContainer{{
				Name:           "web",
				Image:          "nginx:1.27.3",
				ImageCreatedAt: &freshImg,
				Mounts: []shared.HealthDockerMount{
					{Source: "/etc", Destination: "/host-etc", RW: false},        // read-only -> ok
					{Source: "/etc/nginx", Destination: "/etc/nginx", RW: true},  // subdir -> ok
				},
			}},
		},
	}
	for _, r := range []shared.HealthCheckResult{
		evalDockerPrivileged(cleanDocker),
		evalDockerHostRoot(cleanDocker),
		evalDockerStaleImage(cleanDocker, oldCtx),
		evalDockerLatestTag(cleanDocker),
	} {
		if r.Status != shared.HealthStatusPass {
			t.Fatalf("%s on clean container: want pass, got %+v", r.ID, r)
		}
	}

	// docker.privileged fail (both privileged flag and docker.sock mount).
	privDocker := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "c1", Image: "alpine:3.22", Privileged: true},
				{Name: "c2", Image: "portainer:2.21", Mounts: []shared.HealthDockerMount{{Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock", RW: false}}},
			},
		},
	}
	if r := evalDockerPrivileged(privDocker); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium || !strings.Contains(r.Actual, "c1") || !strings.Contains(r.Actual, "c2") {
		t.Fatalf("docker.privileged fail unexpected: %+v", r)
	}

	// docker.host_root fail (writable /etc/ -> cleaned to /etc).
	rootMountDocker := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "bad-mount", Image: "alpine:3.22", Mounts: []shared.HealthDockerMount{{Source: "/etc/", Destination: "/mnt/etc", RW: true}}},
			},
		},
	}
	if r := evalDockerHostRoot(rootMountDocker); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityMedium || !strings.Contains(r.Actual, "/etc") {
		t.Fatalf("docker.host_root fail unexpected: %+v", r)
	}

	// docker.stale_image fail (>180 days).
	staleDocker := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers:    []shared.HealthDockerContainer{{Name: "old-app", Image: "app:1.0", ImageCreatedAt: &staleImg}},
		},
	}
	if r := evalDockerStaleImage(staleDocker, oldCtx); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityLow {
		t.Fatalf("docker.stale_image fail unexpected: %+v", r)
	}

	// docker.latest_tag: fails on latest/untagged with no VersionEnv, passes when VersionEnv is present!
	latestFail := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "c-latest", Image: "nginx:latest"},
				{Name: "c-notag", Image: "registry:5000/org/custom"},
				{Name: "c-with-env", Image: "postgres:latest", VersionEnv: map[string]string{"PG_VERSION": "16.8"}},
			},
		},
	}
	if r := evalDockerLatestTag(latestFail); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityInfo || !strings.Contains(r.Actual, "c-latest") || !strings.Contains(r.Actual, "c-notag") || strings.Contains(r.Actual, "c-with-env") {
		t.Fatalf("docker.latest_tag unexpected: %+v", r)
	}

	// 6. app.unmanaged: pass, fail (info, calling out deleted binary!), unknown when owner=unknown.
	if r := evalAppUnmanaged(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		ListenersChecked: true,
		Listeners:        []shared.HealthListenerProcess{{Path: "/usr/sbin/sshd", Process: "sshd", Ports: []int{22}, Owner: shared.ListenerOwnerPackage, Package: "openssh-server"}},
	}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("app.unmanaged clean: want pass, got %+v", r)
	}
	if r := evalAppUnmanaged(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		ListenersChecked: true,
		Listeners: []shared.HealthListenerProcess{
			{Path: "/tmp/implant", Process: "implant", Ports: []int{4444}, Owner: shared.ListenerOwnerNone, Deleted: true},
		},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityInfo || !strings.Contains(r.Actual, "可执行文件已被删除，可能是被替换的程序") {
		t.Fatalf("app.unmanaged deleted fail unexpected: %+v", r)
	}
	if r := evalAppUnmanaged(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		ListenersChecked: true,
		Listeners:        []shared.HealthListenerProcess{{Path: "/opt/foo", Process: "foo", Ports: []int{8080}, Owner: shared.ListenerOwnerUnknown}},
	}}); r.Status != shared.HealthStatusUnknown {
		t.Fatalf("app.unmanaged unknown owner: want unknown, got %+v", r)
	}

	// 7. pkg.update_available: pass when only security updates or no candidates; fail (info) when non-security candidate exists.
	if r := evalPkgUpdateAvailable(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		PackagesChecked: true,
		Packages: []shared.HealthPackageVersion{
			{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Candidate: "1:9.6p1-3ubuntu13.8", CandidateSecurity: true, Origin: shared.PackageOriginDistro},
			{Name: "sudo", Version: "1.9.15p5-3ubuntu5"},
		},
	}}); r.Status != shared.HealthStatusPass {
		t.Fatalf("pkg.update_available security-only: want pass, got %+v", r)
	}
	if r := evalPkgUpdateAvailable(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		PackagesChecked: true,
		Packages: []shared.HealthPackageVersion{
			{Name: "docker-ce", Version: "5:27.3.1", Candidate: "5:27.4.0", CandidateSecurity: false, Origin: shared.PackageOriginThirdParty},
		},
	}}); r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityInfo || !strings.Contains(r.Summary, "docker-ce") {
		t.Fatalf("pkg.update_available non-security fail unexpected: %+v", r)
	}
}

func TestSanitizeIncomingHealthFactsDropsNonAllowlistedDockerEnv(t *testing.T) {
	facts := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{{
				Name:  "db",
				Image: "postgres:16",
				VersionEnv: map[string]string{
					"PG_VERSION":          "16.8\x1b[31m",
					"POSTGRES_PASSWORD":   "super-secret-password",
					"MYSQL_ROOT_PASSWORD": "another-secret",
					"CUSTOM_API_KEY":      "tok_123",
				},
			}},
		},
		Apps: &shared.HealthAppsFacts{
			Packages: []shared.HealthPackageVersion{{
				Name:              "docker-ce",
				Version:           "27.3.1",
				Candidate:         "27.4.0",
				CandidateSecurity: true, // MUST be forced false for third_party!
				Origin:            shared.PackageOriginThirdParty,
			}},
		},
	}
	sanitizeIncomingHealthFacts(&facts)
	env := facts.Docker.Containers[0].VersionEnv
	if len(env) != 1 || env["PG_VERSION"] != "16.8" {
		t.Fatalf("expected ONLY sanitized PG_VERSION to survive, got %+v", env)
	}
	if facts.Apps.Packages[0].CandidateSecurity {
		t.Fatalf("third_party package must not keep CandidateSecurity=true after sanitize")
	}
}

func TestBuildServerSoftwareVersionsSourcesAndPriorities(t *testing.T) {
	srv := shared.Server{
		CoreVersion:  "1.12.4",
		AgentVersion: "0.6.37",
	}
	facts := &shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			PackagesChecked: true,
			ForwardVersion:  "0.6.37",
			Packages: []shared.HealthPackageVersion{
				{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Candidate: "1:9.6p1-3ubuntu13.8", CandidateSecurity: true, Origin: shared.PackageOriginDistro},
				{Name: "docker-ce", Version: "5:27.3.1", Candidate: "5:27.4.0", Origin: shared.PackageOriginThirdParty},
			},
			ListenersChecked: true,
			Listeners: []shared.HealthListenerProcess{
				{Path: "/opt/custom/srv", Process: "custom-srv", Ports: []int{9000}, Owner: shared.ListenerOwnerNone},
				{Path: "/usr/sbin/sshd", Process: "sshd", Ports: []int{22}, Owner: shared.ListenerOwnerPackage, Package: "openssh-server"},
			},
		},
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "db", Image: "postgres:16", VersionEnv: map[string]string{"PG_VERSION": "16.8"}},
				{Name: "web", Image: "nginx:1.27.3"},
				{Name: "mystery", Image: "myorg/app:latest"},
			},
		},
	}
	rows := buildServerSoftwareVersions(srv, facts, "0.6.38", nil, time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	byKey := map[string]shared.HealthSoftwareVersion{}
	for _, r := range rows {
		byKey[r.Source+":"+r.Name] = r
	}
	if r := byKey["面板组件:sing-box"]; r.CurrentVersion != "1.12.4" || r.CandidateVersion != shared.PinnedSingBoxVersion || !r.CandidatePinned {
		t.Fatalf("sing-box row unexpected: %+v", r)
	}
	if r := byKey["面板组件:mui-agent"]; r.CurrentVersion != "0.6.37" || r.CandidateVersion != "0.6.38" {
		t.Fatalf("mui-agent row unexpected: %+v", r)
	}
	if r := byKey["系统包:OpenSSH"]; r.CandidateVersion != "1:9.6p1-3ubuntu13.8" || !r.CandidateSecurity {
		t.Fatalf("OpenSSH row unexpected: %+v", r)
	}
	if r := byKey["第三方软件源:Docker Engine"]; r.CandidateVersion != "5:27.4.0" || r.CandidateSecurity {
		t.Fatalf("Docker Engine third-party row unexpected: %+v", r)
	}
	if r := byKey["容器 db:PostgreSQL"]; r.CurrentVersion != "16.8" {
		t.Fatalf("container db should prioritize PG_VERSION over tag: %+v", r)
	}
	if r := byKey["容器 web:nginx"]; r.CurrentVersion != "1.27.3" {
		t.Fatalf("container web should fall back to image tag: %+v", r)
	}
	if r := byKey["容器 mystery:myorg/app"]; r.CurrentVersion != "未知" {
		t.Fatalf("container mystery with :latest and no env should show 未知: %+v", r)
	}
	if r := byKey["手动安装:custom-srv"]; r.CurrentVersion != "未知" {
		t.Fatalf("unmanaged custom-srv should show 未知: %+v", r)
	}
	if _, exists := byKey["手动安装:sshd"]; exists {
		t.Fatalf("packaged sshd must not appear as 手动安装")
	}
}

func TestPhaseB2EndToEndUploadReportSoftwareVersionsAndIgnore(t *testing.T) {
	p := newTestMui(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.app.healthNow = func() time.Time { return now }

	token := "b2-e2e-token"
	freshImg := now.Add(-10 * 24 * time.Hour)
	facts := cleanPhaseCFacts(now)
	facts.Apps = &shared.HealthAppsFacts{
		PackagesChecked: true,
		ForwardVersion:  "0.6.37",
		Packages: []shared.HealthPackageVersion{
			{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Candidate: "1:9.6p1-3ubuntu13.8", CandidateSecurity: true, Origin: shared.PackageOriginDistro},
			{Name: "nginx", Version: "1.24.0-2ubuntu7", Candidate: "1.24.0-2ubuntu7.1", Origin: shared.PackageOriginDistro},
		},
		ListenersChecked: true,
		Listeners: []shared.HealthListenerProcess{
			{Path: "/usr/sbin/sshd", Process: "sshd", Ports: []int{22}, Owner: shared.ListenerOwnerPackage, Package: "openssh-server"},
			{Path: "/opt/custom/bin/app", Process: "custom-app", Ports: []int{8888}, Owner: shared.ListenerOwnerNone},
		},
		RedisProbes: []shared.HealthRedisProbe{
			{Port: 6379, ConnectAddr: "127.0.0.1", ListenAddr: "127.0.0.1", Result: shared.RedisAuthRequired},
		},
	}
	facts.Docker = &shared.HealthDockerFacts{
		DockerPresent: true,
		Version:       "27.4.1",
		Containers: []shared.HealthDockerContainer{{
			ID:             "111111111111",
			Name:           "pg-prod",
			Image:          "postgres:16",
			ImageCreatedAt: &freshImg,
			Privileged:     true,
			VersionEnv: map[string]string{
				"PG_VERSION":        "16.8",
				"POSTGRES_PASSWORD": "must-be-dropped-by-panel-sanitize",
			},
		}},
	}

	srv := seedHealthServerAndUpload(t, p, "srv-b2", token, facts, now, "60000000000000000000000000000001")

	// Verify stored facts dropped POSTGRES_PASSWORD!
	stored, err := p.store.LoadHealthReport(srv.ID)
	if err != nil || stored == nil || stored.Facts.Docker == nil {
		t.Fatalf("load stored report: %+v %v", stored, err)
	}
	if _, leaked := stored.Facts.Docker.Containers[0].VersionEnv["POSTGRES_PASSWORD"]; leaked {
		t.Fatalf("POSTGRES_PASSWORD was persisted in mui_health_reports!")
	}

	// Verify GET /api/servers/{id}/health returns docker.privileged failed + softwareVersions populated.
	code, body := healthAPICall(p, "GET", "/api/servers/"+srv.ID+"/health", nil)
	if code != 200 {
		t.Fatalf("get detail: %d %s", code, body)
	}
	if !strings.Contains(body, `"docker.privileged"`) || !strings.Contains(body, `"softwareVersions"`) || !strings.Contains(body, `"容器 pg-prod"`) {
		t.Fatalf("unexpected B2-1 report body: %s", body)
	}

	// Verify new check docker.privileged can be ignored via Phase C API!
	code, igBody := healthAPICall(p, "POST", "/api/servers/"+srv.ID+"/health/ignores", map[string]any{
		"checkId":       "docker.privileged",
		"reason":        "legacy dind runner",
		"days":          30,
		"reportVersion": latestHealthReportVersion(t, p, srv.ID),
		"ignoreVersion": "r0:none",
	})
	if code != 200 {
		t.Fatalf("ignore docker.privileged: want 200, got %d %s", code, igBody)
	}
}

func TestEvalAppRedisNoAuthDualProbeAndProtectedMode(t *testing.T) {
	// 1. Loopback +PONG, external -DENIED (protected mode) -> medium (NOT critical!), with protected-mode warning.
	rProt := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "0.0.0.0",
			ExternalAddr:   "192.168.1.10",
			LoopbackResult: shared.RedisAuthNone,
			ExternalResult: shared.RedisAuthProtected,
		}},
	}})
	if rProt.Status != shared.HealthStatusFail || rProt.Severity != shared.HealthSeverityMedium {
		t.Fatalf("protected mode must be fail/medium, got %+v", rProt)
	}
	if rProt.Summary != "Redis 未设密码，本机任何用户和进程都能访问" {
		t.Fatalf("unexpected protected-mode summary: %q", rProt.Summary)
	}
	if !strings.Contains(rProt.Actual, "已开启保护模式") ||
		!strings.Contains(rProt.Actual, "目前靠保护模式阻止外部访问，修改配置时容易失效，建议设置密码") {
		t.Fatalf("protected-mode actual missing required wording: %q", rProt.Actual)
	}

	// 2. Both loopback and external +PONG -> critical.
	rExt := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "0.0.0.0",
			ExternalAddr:   "192.168.1.10",
			ContainerName:  "redis-open",
			LoopbackResult: shared.RedisAuthNone,
			ExternalResult: shared.RedisAuthNone,
		}},
	}})
	if rExt.Status != shared.HealthStatusFail || rExt.Severity != shared.HealthSeverityCritical {
		t.Fatalf("both noauth must be fail/critical, got %+v", rExt)
	}
	if rExt.Summary != "Redis 对外开放且无需密码" {
		t.Fatalf("unexpected critical summary: %q", rExt.Summary)
	}
	if !strings.Contains(rExt.Actual, "UFW") || !strings.Contains(rExt.Actual, "192.168.1.10") {
		t.Fatalf("critical actual unexpected: %q", rExt.Actual)
	}

	// 3. Loopback-only noauth (ExternalResult empty) -> medium, no protected-mode warning.
	rLoopOnly := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "127.0.0.1",
			LoopbackResult: shared.RedisAuthNone,
		}},
	}})
	if rLoopOnly.Status != shared.HealthStatusFail || rLoopOnly.Severity != shared.HealthSeverityMedium || rLoopOnly.Summary != "Redis 未设密码，本机任何用户和进程都能访问" {
		t.Fatalf("loopback-only noauth unexpected: %+v", rLoopOnly)
	}
	if strings.Contains(rLoopOnly.Actual, "目前靠保护模式") {
		t.Fatalf("loopback-only should not claim protected-mode block: %q", rLoopOnly.Actual)
	}

	// 4. Loopback noauth + external auth_required -> medium.
	rLoopAuth := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "0.0.0.0",
			LoopbackResult: shared.RedisAuthNone,
			ExternalResult: shared.RedisAuthRequired,
		}},
	}})
	if rLoopAuth.Status != shared.HealthStatusFail || rLoopAuth.Severity != shared.HealthSeverityMedium {
		t.Fatalf("loopback noauth + external auth_required unexpected: %+v", rLoopAuth)
	}

	// 5. Loopback noauth + external unknown -> medium with external-unknown note.
	rLoopUnk := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "0.0.0.0",
			LoopbackResult: shared.RedisAuthNone,
			ExternalResult: shared.RedisAuthUnknown,
		}},
	}})
	if rLoopUnk.Status != shared.HealthStatusFail || rLoopUnk.Severity != shared.HealthSeverityMedium || !strings.Contains(rLoopUnk.Actual, "外部探测未知") {
		t.Fatalf("loopback noauth + external unknown unexpected: %+v", rLoopUnk)
	}

	// 6. Both protected -> pass showing protected mode.
	rAllProt := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "127.0.0.1",
			ListenAddr:     "0.0.0.0",
			LoopbackResult: shared.RedisAuthProtected,
			ExternalResult: shared.RedisAuthProtected,
		}},
	}})
	if rAllProt.Status != shared.HealthStatusPass || !strings.Contains(rAllProt.Summary, "已开启保护模式") {
		t.Fatalf("both protected unexpected: %+v", rAllProt)
	}

	// 7. Neither noauth, external unknown -> unknown.
	rUnk := evalAppRedisNoAuth(shared.HealthFacts{Apps: &shared.HealthAppsFacts{
		RedisProbes: []shared.HealthRedisProbe{{
			Port:           6379,
			ConnectAddr:    "::1",
			ListenAddr:     "::",
			LoopbackResult: shared.RedisAuthRequired,
			ExternalResult: shared.RedisAuthUnknown,
		}},
	}})
	if rUnk.Status != shared.HealthStatusUnknown || !strings.Contains(rUnk.Actual, "外部探测未知") {
		t.Fatalf("external unknown unexpected: %+v", rUnk)
	}

	// 8. Sanitizer preserves dual-probe protected status and ExternalAddr without clobbering empty Result.
	facts := shared.HealthFacts{
		Apps: &shared.HealthAppsFacts{
			RedisProbes: []shared.HealthRedisProbe{{
				Port:           6379,
				ConnectAddr:    "127.0.0.1",
				ListenAddr:     "0.0.0.0",
				ExternalAddr:   "192.168.1.10\x1b[31m",
				LoopbackResult: shared.RedisAuthNone,
				ExternalResult: shared.RedisAuthProtected,
			}},
		},
	}
	sanitizeIncomingHealthFacts(&facts)
	got := facts.Apps.RedisProbes[0]
	if got.ExternalAddr != "192.168.1.10" || got.LoopbackResult != shared.RedisAuthNone || got.ExternalResult != shared.RedisAuthProtected || got.Result != "" {
		t.Fatalf("sanitizeIncomingHealthFacts mangled dual Redis probe: %+v", got)
	}
}

func TestEvalDockerLatestTagAllowsDigestPinnedImagesAndImageIDs(t *testing.T) {
	const digest = "4f8c9a12b3e4567890abcdef1234567890abcdef1234567890abcdef12345678"

	pinned := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "c-digest", Image: "nginx@sha256:" + digest},
				{Name: "c-latest-digest", Image: "nginx:latest@sha256:" + digest},
				{Name: "c-reg-digest", Image: "registry:5000/org/app@sha256:" + digest},
				{Name: "c-image-id", Image: "sha256:" + digest},
			},
		},
	}
	if r := evalDockerLatestTag(pinned); r.Status != shared.HealthStatusPass {
		t.Fatalf("digest-pinned images and image IDs must pass docker.latest_tag, got %+v", r)
	}

	// Bare image ID must NOT treat the digest hash as a version tag in software versions.
	if v := dockerContainerResolvedVersion(shared.HealthDockerContainer{Name: "c-image-id", Image: "sha256:" + digest}); v != "未知" {
		t.Fatalf("bare sha256 image ID version: want 未知, got %q", v)
	}

	// Malformed digests and unpinned latest/empty tags still fail when VersionEnv is empty.
	unpinned := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Containers: []shared.HealthDockerContainer{
				{Name: "c-bad-digest", Image: "nginx@sha256:nothex"},
				{Name: "c-empty-digest", Image: "nginx@sha256:"},
				{Name: "c-latest", Image: "nginx:latest"},
				{Name: "c-notag", Image: "nginx"},
			},
		},
	}
	r := evalDockerLatestTag(unpinned)
	if r.Status != shared.HealthStatusFail || r.Severity != shared.HealthSeverityInfo {
		t.Fatalf("malformed/unpinned images must fail docker.latest_tag, got %+v", r)
	}
	for _, want := range []string{"c-bad-digest", "c-empty-digest", "c-latest", "c-notag"} {
		if !strings.Contains(r.Actual, want) {
			t.Fatalf("expected %s in docker.latest_tag failure actual, got %q", want, r.Actual)
		}
	}
}
