package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mui/internal/shared"
)

func TestValidateDockerAPIRequestAllowlist(t *testing.T) {
	validID12 := "0123456789ab"
	validID64 := strings.Repeat("a", 64)
	validSha := "sha256:" + strings.Repeat("f", 64)

	good := []struct{ method, path string }{
		{http.MethodGet, "/version"},
		{http.MethodGet, "/containers/json"},
		{http.MethodGet, "/containers/" + validID12 + "/json"},
		{http.MethodGet, "/containers/" + validID64 + "/json"},
		{http.MethodGet, "/images/" + validID12 + "/json"},
		{http.MethodGet, "/images/" + validSha + "/json"},
	}
	for _, tc := range good {
		if err := validateDockerAPIRequest(tc.method, tc.path); err != nil {
			t.Fatalf("expected allow (%s %s), got error: %v", tc.method, tc.path, err)
		}
	}

	bad := []struct{ method, path string }{
		{http.MethodPost, "/version"},
		{http.MethodPost, "/containers/json"},
		{http.MethodPost, "/containers/" + validID12 + "/json"},
		{http.MethodDelete, "/containers/" + validID12 + "/json"},
		{http.MethodPut, "/images/" + validSha + "/json"},
		{http.MethodHead, "/version"},
		{http.MethodGet, "/containers/" + validID12 + "/exec"},
		{http.MethodGet, "/containers/" + validID12 + "/logs"},
		{http.MethodGet, "/containers/" + validID12 + "/attach"},
		{http.MethodGet, "/containers/" + validID12 + "/kill"},
		{http.MethodGet, "/containers/json?all=1"},
		{http.MethodGet, "/version#frag"},
		{http.MethodGet, "/../version"},
		{http.MethodGet, "//version"},
		{http.MethodGet, "/containers/0123456789a/json"},           // 11 hex chars (<12)
		{http.MethodGet, "/containers/0123456789AB/json"},          // uppercase rejected
		{http.MethodGet, "/containers/not-hex-id-1234/json"},       // non-hex rejected
		{http.MethodGet, "/images/sha256:0123456789ab/json"},       // short sha256 (<64)
		{http.MethodGet, "/images/sha256:" + strings.Repeat("g", 64) + "/json"}, // non-hex g
		{http.MethodGet, "/info"},
		{http.MethodGet, "/events"},
	}
	for _, tc := range bad {
		if err := validateDockerAPIRequest(tc.method, tc.path); err == nil {
			t.Fatalf("expected allowlist rejection for (%s %s), got nil", tc.method, tc.path)
		}
	}
}

func TestCollectDockerFactsUnixSocketEnvFilterAndSizeCap(t *testing.T) {
	cid1 := "1111111111111111111111111111111111111111111111111111111111111111"
	cid2 := "2222222222222222222222222222222222222222222222222222222222222222"
	cid3 := "3333333333333333333333333333333333333333333333333333333333333333"
	img1 := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Use a short /tmp dir so the Unix socket path stays well below macOS's 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "mui-dk-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"Version":"27.4.1"}`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"Id":"` + cid1 + `","Names":["/pg-main"],"Image":"postgres:16","ImageID":"` + img1 + `"},
			{"Id":"` + cid2 + `","Names":["/oversized-box"],"Image":"busybox:1.36","ImageID":"` + img1 + `"},
			{"Id":"` + cid3 + `","Names":["/bad-json-box"],"Image":"app:1.0","ImageID":"` + img1 + `"}
		]`))
	})
	mux.HandleFunc("/containers/"+cid1+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + cid1 + `",
			"Name":"/pg-main",
			"Image":"` + img1 + `",
			"Config":{
				"Image":"postgres:16",
				"Env":[
					"POSTGRES_PASSWORD=secret",
					"AWS_SECRET_ACCESS_KEY=very_secret_aws_key",
					"PG_VERSION=16.8",
					"PATH=/usr/local/sbin:/usr/local/bin"
				]
			},
			"HostConfig":{
				"Privileged":false,
				"NetworkMode":"bridge"
			},
			"NetworkSettings":{
				"Ports":{
					"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"5432"}]
				}
			},
			"Mounts":[
				{"Type":"bind","Source":"/var/lib/pgdata","Destination":"/var/lib/postgresql/data","RW":true}
			]
		}`))
	})
	// cid2 exceeds the 1 MiB response body cap -> must be recorded as InspectError without failing cid1.
	mux.HandleFunc("/containers/"+cid2+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + cid2 + `","Pad":"` + strings.Repeat("A", dockerMaxResponseBytes+512) + `"}`))
	})
	// cid3 returns malformed JSON containing a secret -> error message must NOT leak the secret!
	mux.HandleFunc("/containers/"+cid3+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Env":["POSTGRES_PASSWORD=malformed_secret_leak"`))
	})
	mux.HandleFunc("/images/"+img1+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + img1 + `",
			"RepoTags":["postgres:16"],
			"RepoDigests":["postgres@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
			"Created":"2026-10-01T00:00:00Z",
			"Os":"linux",
			"Architecture":"amd64",
			"Variant":"",
			"Config":{
				"Env":[
					"PG_VERSION=16.4",
					"REDIS_VERSION=7.4.1",
					"DB_SECRET=image_secret_should_never_leak"
				]
			}
		}`))
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	env := &fakeHealthEnv{dockerSocket: sockPath}
	facts := &shared.HealthFacts{Errors: map[string]string{}}
	collectDockerFacts(context.Background(), env, facts, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})

	if facts.Docker == nil || !facts.Docker.DockerPresent || facts.Docker.Version != "27.4.1" {
		t.Fatalf("unexpected docker header: %+v", facts.Docker)
	}
	if len(facts.Docker.Containers) != 3 {
		t.Fatalf("want 3 containers, got %d: %+v", len(facts.Docker.Containers), facts.Docker.Containers)
	}

	byName := map[string]shared.HealthDockerContainer{}
	for _, c := range facts.Docker.Containers {
		byName[c.Name] = c
	}

	pg := byName["pg-main"]
	if pg.InspectError != "" {
		t.Fatalf("pg-main unexpected inspect error: %s", pg.InspectError)
	}
	// Container PG_VERSION=16.8 overrides image PG_VERSION=16.4; image REDIS_VERSION=7.4.1 preserved.
	if pg.VersionEnv["PG_VERSION"] != "16.8" || pg.VersionEnv["REDIS_VERSION"] != "7.4.1" || len(pg.VersionEnv) != 2 {
		t.Fatalf("unexpected pg VersionEnv: %+v", pg.VersionEnv)
	}
	if pg.ImageOS != "linux" || pg.ImageArch != "amd64" || len(pg.RepoDigests) != 1 || pg.ImageCreatedAt == nil {
		t.Fatalf("unexpected pg image metadata: %+v", pg)
	}
	if len(pg.Ports) != 1 || pg.Ports[0].HostIP != "127.0.0.1" || pg.Ports[0].HostPort != 5432 {
		t.Fatalf("unexpected pg ports: %+v", pg.Ports)
	}

	if oversized := byName["oversized-box"]; oversized.InspectError == "" || !strings.Contains(oversized.InspectError, "1 MB") {
		t.Fatalf("oversized-box should record 1 MB inspect error: %+v", oversized)
	}
	if badJSON := byName["bad-json-box"]; badJSON.InspectError == "" {
		t.Fatalf("bad-json-box should record inspect error: %+v", badJSON)
	}

	// HARD SECURITY ASSERTION: zero secrets or non-allowlisted env names anywhere in facts or errors!
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(raw)
	for _, secret := range []string{"secret", "POSTGRES_PASSWORD", "AWS_SECRET_ACCESS_KEY", "DB_SECRET", "image_secret_should_never_leak", "malformed_secret_leak"} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("SECURITY VIOLATION: serialized facts leaked %q:\n%s", secret, serialized)
		}
	}
}

func TestCollectDockerFactsSocketAbsentSetsDockerPresentFalse(t *testing.T) {
	env := &fakeHealthEnv{dockerSocket: ""}
	facts := &shared.HealthFacts{Errors: map[string]string{}}
	collectDockerFacts(context.Background(), env, facts, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})
	if facts.Docker == nil || facts.Docker.DockerPresent {
		t.Fatalf("expected DockerPresent=false when socket missing, got %+v", facts.Docker)
	}
	if len(facts.Errors) != 0 {
		t.Fatalf("missing docker socket must not be treated as error: %+v", facts.Errors)
	}
}

// TestCollectDockerFactsLiveSocket runs an end-to-end read-only scan against
// the real Docker daemon Unix socket when MUI_TEST_LIVE_DOCKER=1 is set.
func TestCollectDockerFactsLiveSocket(t *testing.T) {
	if os.Getenv("MUI_TEST_LIVE_DOCKER") != "1" {
		t.Skip("set MUI_TEST_LIVE_DOCKER=1 to run live Docker socket integration test")
	}
	sock := findDockerSocketOS()
	if sock == "" {
		t.Fatalf("no Docker Unix socket found at /var/run/docker.sock or /run/docker.sock")
	}
	env := &fakeHealthEnv{dockerSocket: sock}
	facts := &shared.HealthFacts{Errors: map[string]string{}}
	collectDockerFacts(context.Background(), env, facts, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})
	if facts.Docker == nil || !facts.Docker.DockerPresent || facts.Docker.Version == "" {
		t.Fatalf("expected live DockerPresent=true with version, got %+v errors=%+v", facts.Docker, facts.Errors)
	}
	if len(facts.Docker.Containers) == 0 {
		t.Fatalf("expected at least 1 running container from live Docker daemon")
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(raw)
	if forbidden := os.Getenv("MUI_TEST_FORBIDDEN_SECRET"); forbidden != "" && strings.Contains(serialized, forbidden) {
		t.Fatalf("SECURITY VIOLATION: live Docker scan output leaked secret %q", forbidden)
	}
	for _, c := range facts.Docker.Containers {
		for k := range c.VersionEnv {
			if !shared.IsAllowedDockerVersionEnv(k) {
				t.Fatalf("SECURITY VIOLATION: non-allowlisted env var %q found on container %s", k, c.Name)
			}
		}
	}
	t.Logf("live Docker %s: collected %d containers (truncated=%v)", facts.Docker.Version, len(facts.Docker.Containers), facts.Docker.ContainersTruncated)
}

func TestCollectDockerFacts_ContainerdImageStoreAndIdentity(t *testing.T) {
	makeID := func(hexChar string) string { return strings.Repeat(hexChar, 64) }
	cidBuild := makeID("1")
	cidPull := makeID("2")
	cidUnknown := makeID("3")
	cidClassic := makeID("4")
	cidBoth := makeID("5")
	cidPullCap := makeID("6")
	cidImgErr := makeID("7")

	imgBuild := "sha256:" + makeID("a")
	imgPull := "sha256:" + makeID("b")
	imgUnknown := "sha256:" + makeID("c")
	imgClassic := "sha256:" + makeID("d")
	imgBoth := "sha256:" + makeID("e")
	imgPullCap := "sha256:" + makeID("f")
	imgErr := "sha256:" + makeID("9")

	sockDir, err := os.MkdirTemp("/tmp", "mui-dk-id-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()

	containerSpecs := []struct {
		cid, name, image, imgID string
	}{
		{cidBuild, "mui-web", "mui-web:latest", imgBuild},
		{cidPull, "postgres", "postgres:15.20-bookworm", imgPull},
		{cidUnknown, "ip", "ip:latest", imgUnknown},
		{cidClassic, "classic-app", "nginx:1.26", imgClassic},
		{cidBoth, "both-app", "ghcr.io/org/both:1.0", imgBoth},
		{cidPullCap, "many-pulls", "redis:7", imgPullCap},
		{cidImgErr, "img-err", "broken:1.0", imgErr},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Version":"29.10.2"}`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		var list []map[string]any
		for _, cs := range containerSpecs {
			list = append(list, map[string]any{
				"Id":      cs.cid,
				"Names":   []string{"/" + cs.name},
				"Image":   cs.image,
				"ImageID": cs.imgID,
			})
		}
		_ = json.NewEncoder(w).Encode(list)
	})
	for _, cs := range containerSpecs {
		cs := cs
		mux.HandleFunc("/containers/"+cs.cid+"/json", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id":    cs.cid,
				"Name":  "/" + cs.name,
				"Image": cs.imgID,
				"Config": map[string]any{
					"Image": cs.image,
				},
				"HostConfig": map[string]any{
					"NetworkMode": "bridge",
				},
			})
		})
	}

	// 1. Descriptor + Identity.Build -> containerd / build, Build.Ref must NOT leak.
	mux.HandleFunc("/images/"+imgBuild+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + imgBuild + `",
			"RepoTags":["mui-web:latest"],
			"RepoDigests":["mui-web@` + imgBuild + `"],
			"Os":"linux","Architecture":"amd64",
			"Descriptor":{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"` + imgBuild + `","size":856},
			"Identity":{"Build":[{"Ref":"secret-buildkit-ref-should-not-leak","CreatedAt":"2026-12-12T12:00:00Z"}]}
		}`))
	})
	// 2. Descriptor + Identity.Pull -> containerd / pull with repos.
	mux.HandleFunc("/images/"+imgPull+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + imgPull + `",
			"RepoTags":["postgres:15.20-bookworm"],
			"RepoDigests":["postgres@` + imgPull + `"],
			"Os":"linux","Architecture":"amd64",
			"Descriptor":{"digest":"` + imgPull + `"},
			"Identity":{"Pull":[{"Repository":"docker.io/library/postgres"}]}
		}`))
	})
	// 3. Descriptor + Identity=null -> containerd / unknown.
	mux.HandleFunc("/images/"+imgUnknown+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + imgUnknown + `",
			"RepoTags":["ip:latest"],
			"RepoDigests":["ip@` + imgUnknown + `"],
			"Os":"linux","Architecture":"amd64",
			"Descriptor":{"digest":"` + imgUnknown + `"},
			"Identity":null
		}`))
	})
	// 4. Classic store: no Descriptor, no Identity -> classic / empty source & repos.
	mux.HandleFunc("/images/"+imgClassic+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + imgClassic + `",
			"RepoTags":["nginx:1.26"],
			"RepoDigests":["nginx@` + imgClassic + `"],
			"Os":"linux","Architecture":"amd64"
		}`))
	})
	// 5. Both Build and Pull -> pull.
	mux.HandleFunc("/images/"+imgBoth+"/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id":"` + imgBoth + `",
			"RepoTags":["ghcr.io/org/both:1.0"],
			"RepoDigests":["ghcr.io/org/both@` + imgBoth + `"],
			"Os":"linux","Architecture":"amd64",
			"Descriptor":{"digest":"` + imgBoth + `"},
			"Identity":{
				"Build":[{"Ref":"build-ref-1"}],
				"Pull":[{"Repository":"ghcr.io/org/both"}]
			}
		}`))
	})
	// 6. Pull >5 items, with empty strings, ANSI escapes, and >256 rune repo -> capped at 5 & sanitized.
	longRepo := "ghcr.io/org/" + strings.Repeat("r", 300)
	mux.HandleFunc("/images/"+imgPullCap+"/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":           imgPullCap,
			"RepoTags":     []string{"redis:7"},
			"RepoDigests":  []string{"redis@" + imgPullCap},
			"Os":           "linux",
			"Architecture": "amd64",
			"Descriptor":   map[string]any{"digest": imgPullCap},
			"Identity": map[string]any{
				"Pull": []map[string]string{
					{"Repository": ""},
					{"Repository": "   "},
					{"Repository": "\x1b[31mdocker.io/library/redis"},
					{"Repository": longRepo},
					{"Repository": "ghcr.io/a/b"},
					{"Repository": "quay.io/c/d"},
					{"Repository": "gcr.io/e/f"},
					{"Repository": "lscr.io/g/h"},
					{"Repository": "mcr.microsoft.com/i/j"},
				},
			},
		})
	})
	// 7. Image inspect returns 500 -> ImageStore, ImageSource, ImagePullRepos all empty.
	mux.HandleFunc("/images/"+imgErr+"/json", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	env := &fakeHealthEnv{dockerSocket: sockPath}
	facts := &shared.HealthFacts{Errors: map[string]string{}}
	collectDockerFacts(context.Background(), env, facts, func(k string, e error) {
		facts.Errors[k] = e.Error()
	})

	byName := map[string]shared.HealthDockerContainer{}
	for _, c := range facts.Docker.Containers {
		byName[c.Name] = c
	}

	if c := byName["mui-web"]; c.ImageStore != "containerd" || c.ImageSource != "build" || len(c.ImagePullRepos) != 0 {
		t.Fatalf("case 1 (build): got %+v", c)
	}
	if c := byName["postgres"]; c.ImageStore != "containerd" || c.ImageSource != "pull" || !slices.Equal(c.ImagePullRepos, []string{"docker.io/library/postgres"}) {
		t.Fatalf("case 2 (pull): got %+v", c)
	}
	if c := byName["ip"]; c.ImageStore != "containerd" || c.ImageSource != "unknown" || len(c.ImagePullRepos) != 0 {
		t.Fatalf("case 3 (unknown): got %+v", c)
	}
	if c := byName["classic-app"]; c.ImageStore != "classic" || c.ImageSource != "" || len(c.ImagePullRepos) != 0 {
		t.Fatalf("case 4 (classic): got %+v", c)
	}
	if c := byName["both-app"]; c.ImageStore != "containerd" || c.ImageSource != "pull" || !slices.Equal(c.ImagePullRepos, []string{"ghcr.io/org/both"}) {
		t.Fatalf("case 5 (build+pull): got %+v", c)
	}
	if c := byName["many-pulls"]; c.ImageStore != "containerd" || c.ImageSource != "pull" || len(c.ImagePullRepos) != 5 {
		t.Fatalf("case 6 (cap 5): got len=%d repos=%+v", len(c.ImagePullRepos), c.ImagePullRepos)
	} else {
		if c.ImagePullRepos[0] != "docker.io/library/redis" {
			t.Fatalf("case 6 ANSI not stripped: %q", c.ImagePullRepos[0])
		}
		if len([]rune(c.ImagePullRepos[1])) != 256 {
			t.Fatalf("case 6 long repo not truncated to 256: len=%d", len([]rune(c.ImagePullRepos[1])))
		}
	}
	if c := byName["img-err"]; c.ImageStore != "" || c.ImageSource != "" || len(c.ImagePullRepos) != 0 || c.InspectError == "" {
		t.Fatalf("case 7 (inspect fail): got %+v", c)
	}

	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-buildkit-ref-should-not-leak") {
		t.Fatalf("Build.Ref must never be reported in serialized facts: %s", string(raw))
	}
}
