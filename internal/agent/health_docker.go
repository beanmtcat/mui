package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	dockerTotalTimeout     = 20 * time.Second
	dockerRequestTimeout   = 5 * time.Second
	dockerMaxResponseBytes = 1 << 20 // 1 MiB per response
	dockerMaxContainers    = 100
	dockerMaxMounts        = 50
	dockerMaxPorts         = 64
	dockerMaxRepoRefs      = 5
	dockerMaxEnvValRunes   = 32
)

var (
	dockerIDRe        = regexp.MustCompile(`^(?:[0-9a-f]{12,64}|sha256:[0-9a-f]{64})$`)
	dockerSocketPaths = []string{"/var/run/docker.sock", "/run/docker.sock"}
)

// findDockerSocketOS checks standard Docker daemon Unix socket locations and
// returns the first path that exists and is a Unix socket.
func findDockerSocketOS() string {
	for _, p := range dockerSocketPaths {
		info, err := os.Stat(p)
		if err == nil && info.Mode()&os.ModeSocket != 0 {
			return p
		}
	}
	return ""
}

// validateDockerAPIRequest is the single allowlist chokepoint guarding every
// request sent to the Docker Engine Unix socket:
//   - Only HTTP GET is permitted.
//   - Only /version, /containers/json, /containers/{id}/json, and /images/{id}/json
//     are permitted (no query strings, fragments, traversal, exec, or logs).
//   - {id} must match [0-9a-f]{12,64} or sha256:[0-9a-f]{64}.
func validateDockerAPIRequest(method, rawPath string) error {
	if method != http.MethodGet {
		return fmt.Errorf("docker API method %q is not allowed", method)
	}
	if rawPath == "" || rawPath[0] != '/' {
		return errors.New("docker API path must start with /")
	}
	if strings.ContainsAny(rawPath, "?#\\\r\n\t ") || strings.Contains(rawPath, "..") || strings.Contains(rawPath, "//") {
		return errors.New("docker API path contains disallowed characters")
	}
	switch rawPath {
	case "/version", "/containers/json":
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(rawPath, "/"), "/")
	if len(parts) == 3 && parts[2] == "json" && (parts[0] == "containers" || parts[0] == "images") {
		if dockerIDRe.MatchString(parts[1]) {
			return nil
		}
		return fmt.Errorf("docker API id %q is invalid", shared.SanitizeHealthField(parts[1], 64))
	}
	return fmt.Errorf("docker API path %q is not in allowlist", shared.SanitizeHealthField(rawPath, 96))
}

type dockerReadOnlyClient struct {
	client *http.Client
}

func newDockerReadOnlyClient(sockPath string) *dockerReadOnlyClient {
	dialer := &net.Dialer{Timeout: dockerRequestTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		DisableCompression: false,
	}
	return &dockerReadOnlyClient{
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("docker API redirects are not allowed")
			},
		},
	}
}

func (c *dockerReadOnlyClient) close() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

// getJSON performs a validated GET request against the Docker Unix socket,
// enforces the 5s per-request timeout and 1 MiB response limit, and NEVER
// includes response body contents (which could contain container secrets) in
// any returned error.
func (c *dockerReadOnlyClient) getJSON(ctx context.Context, method, path string, dst any) error {
	if err := validateDockerAPIRequest(method, path); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, dockerRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, "http://docker"+path, nil)
	if err != nil {
		return errors.New("build docker API request failed")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("docker API %s 超时", path)
		}
		return fmt.Errorf("docker API %s 请求失败", path)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker API %s 返回 HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dockerMaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("读取 docker API %s 响应失败", path)
	}
	if len(body) > dockerMaxResponseBytes {
		return fmt.Errorf("docker API %s 响应超过 1 MB 上限", path)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		// Intentionally omit err.Error() so malformed JSON containing env vars can never leak into error strings.
		return fmt.Errorf("解析 docker API %s 响应失败", path)
	}
	return nil
}

type dockerVersionResp struct {
	Version string `json:"Version"`
}

type dockerContainerListItem struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

type dockerContainerInspectResp struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Image   string `json:"Image"`
	Config  struct {
		Image string   `json:"Image"`
		Env   []string `json:"Env"`
	} `json:"Config"`
	HostConfig struct {
		Privileged    bool   `json:"Privileged"`
		NetworkMode   string `json:"NetworkMode"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

type dockerImageInspectResp struct {
	ID           string   `json:"Id"`
	RepoTags     []string `json:"RepoTags"`
	RepoDigests  []string `json:"RepoDigests"`
	Created      string   `json:"Created"`
	OS           string   `json:"Os"`
	Architecture string   `json:"Architecture"`
	Variant      string   `json:"Variant"`
	Config       struct {
		Env []string `json:"Env"`
	} `json:"Config"`
	Descriptor struct {
		Digest string `json:"digest"`
	} `json:"Descriptor"`
	Identity *struct {
		Pull []struct {
			Repository string `json:"Repository"`
		} `json:"Pull"`
		Build []json.RawMessage `json:"Build"`
	} `json:"Identity"`
}

// extractAllowedVersionEnv extracts ONLY the 9 allowlisted software-version
// environment variables. Container variables override image variables.
// Non-allowlisted variable names and values are NEVER stored, logged, or returned.
func extractAllowedVersionEnv(imageEnv, containerEnv []string) map[string]string {
	out := map[string]string{}
	apply := func(list []string) {
		for _, entry := range list {
			k, v, ok := strings.Cut(entry, "=")
			if !ok || !shared.IsAllowedDockerVersionEnv(k) {
				continue
			}
			clean := shared.SanitizeHealthField(v, dockerMaxEnvValRunes)
			if clean != "" {
				out[k] = clean
			}
		}
	}
	apply(imageEnv)
	apply(containerEnv)
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseDockerInspectPorts(portMap map[string][]struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}) ([]shared.HealthDockerPort, bool) {
	if len(portMap) == 0 {
		return nil, false
	}
	var ports []shared.HealthDockerPort
	for key, bindings := range portMap {
		if len(bindings) == 0 {
			continue
		}
		portStr, proto, _ := strings.Cut(key, "/")
		cPort, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err != nil || cPort < 1 || cPort > 65535 {
			continue
		}
		proto = strings.ToLower(shared.SanitizeHealthField(proto, 8))
		if proto == "" {
			proto = "tcp"
		}
		for _, b := range bindings {
			hPort, err := strconv.Atoi(strings.TrimSpace(b.HostPort))
			if err != nil || hPort < 1 || hPort > 65535 {
				continue
			}
			hostIP := shared.SanitizeHealthField(strings.TrimSpace(b.HostIP), 64)
			if hostIP == "" {
				hostIP = "0.0.0.0"
			}
			ports = append(ports, shared.HealthDockerPort{
				HostIP:        hostIP,
				HostPort:      hPort,
				ContainerPort: cPort,
				Proto:         proto,
			})
		}
	}
	truncated := sortAndCapDockerPorts(&ports)
	return ports, truncated
}

func sortAndCapDockerPorts(ports *[]shared.HealthDockerPort) bool {
	p := *ports
	slices.SortFunc(p, func(a, b shared.HealthDockerPort) int {
		if a.HostPort != b.HostPort {
			return a.HostPort - b.HostPort
		}
		if a.ContainerPort != b.ContainerPort {
			return a.ContainerPort - b.ContainerPort
		}
		if a.Proto != b.Proto {
			return strings.Compare(a.Proto, b.Proto)
		}
		return strings.Compare(a.HostIP, b.HostIP)
	})
	// Deduplicate identical bindings.
	dedup := p[:0]
	truncated := false
	for _, item := range p {
		if len(dedup) > 0 && dedup[len(dedup)-1] == item {
			continue
		}
		if len(dedup) >= dockerMaxPorts {
			truncated = true
			break
		}
		dedup = append(dedup, item)
	}
	*ports = dedup
	return truncated
}

func collectDockerFacts(ctx context.Context, env healthEnv, facts *shared.HealthFacts, recordErr func(string, error)) {
	df := &shared.HealthDockerFacts{}
	facts.Docker = df

	sockPath := env.FindDockerSocket()
	if sockPath == "" {
		df.DockerPresent = false
		return
	}
	df.DockerPresent = true
	collectDockerFirewallFacts(ctx, env, df)

	dockerCtx, cancel := context.WithTimeout(ctx, dockerTotalTimeout)
	defer cancel()

	client := newDockerReadOnlyClient(sockPath)
	defer client.close()

	var ver dockerVersionResp
	if err := client.getJSON(dockerCtx, http.MethodGet, "/version", &ver); err != nil {
		recordErr("docker", err)
	} else {
		df.Version = shared.SanitizeHealthField(ver.Version, 64)
	}

	var list []dockerContainerListItem
	if err := client.getJSON(dockerCtx, http.MethodGet, "/containers/json", &list); err != nil {
		recordErr("docker", err)
		return
	}

	df.TotalContainers = len(list)
	if len(list) > dockerMaxContainers {
		df.ContainersTruncated = true
		list = list[:dockerMaxContainers]
	}

	type cachedImage struct {
		resp *dockerImageInspectResp
		err  error
	}
	imgCache := map[string]cachedImage{}
	fetchImage := func(imgID string) (*dockerImageInspectResp, error) {
		if !dockerIDRe.MatchString(imgID) {
			return nil, nil
		}
		if cached, ok := imgCache[imgID]; ok {
			return cached.resp, cached.err
		}
		var img dockerImageInspectResp
		err := client.getJSON(dockerCtx, http.MethodGet, "/images/"+imgID+"/json", &img)
		if err != nil {
			imgCache[imgID] = cachedImage{err: err}
			return nil, err
		}
		imgCache[imgID] = cachedImage{resp: &img}
		return &img, nil
	}

	containers := make([]shared.HealthDockerContainer, 0, len(list))
	for _, item := range list {
		rawName := ""
		if len(item.Names) > 0 {
			rawName = strings.TrimPrefix(item.Names[0], "/")
		}
		c := shared.HealthDockerContainer{
			ID:      shared.SanitizeHealthField(item.ID, 64),
			Name:    shared.SanitizeHealthField(rawName, 128),
			Image:   shared.SanitizeHealthField(item.Image, 256),
			ImageID: shared.SanitizeHealthField(item.ImageID, 128),
		}
		// Fallback ports from list item in case inspect fails or times out.
		if len(item.Ports) > 0 {
			var fallbackPorts []shared.HealthDockerPort
			for _, lp := range item.Ports {
				if lp.PublicPort < 1 || lp.PublicPort > 65535 {
					continue
				}
				hostIP := shared.SanitizeHealthField(strings.TrimSpace(lp.IP), 64)
				if hostIP == "" {
					hostIP = "0.0.0.0"
				}
				proto := strings.ToLower(shared.SanitizeHealthField(lp.Type, 8))
				if proto == "" {
					proto = "tcp"
				}
				fallbackPorts = append(fallbackPorts, shared.HealthDockerPort{
					HostIP:        hostIP,
					HostPort:      lp.PublicPort,
					ContainerPort: lp.PrivatePort,
					Proto:         proto,
				})
			}
			if sortAndCapDockerPorts(&fallbackPorts) {
				c.PortsTruncated = true
			}
			c.Ports = fallbackPorts
		}

		if dockerCtx.Err() != nil {
			c.InspectError = "Docker 采集超过 20 秒总限时"
			containers = append(containers, c)
			continue
		}
		if !dockerIDRe.MatchString(item.ID) {
			c.InspectError = "容器 ID 格式无效"
			containers = append(containers, c)
			continue
		}

		var insp dockerContainerInspectResp
		if err := client.getJSON(dockerCtx, http.MethodGet, "/containers/"+item.ID+"/json", &insp); err != nil {
			c.InspectError = shared.SanitizeHealthField(err.Error(), healthMaxErrorRunes)
			containers = append(containers, c)
			continue
		}

		if n := shared.SanitizeHealthField(strings.TrimPrefix(insp.Name, "/"), 128); n != "" {
			c.Name = n
		}
		if imgRef := shared.SanitizeHealthField(insp.Config.Image, 256); imgRef != "" {
			c.Image = imgRef
		}
		if imgID := shared.SanitizeHealthField(insp.Image, 128); imgID != "" {
			c.ImageID = imgID
		}
		c.Privileged = insp.HostConfig.Privileged
		c.NetworkMode = shared.SanitizeHealthField(insp.HostConfig.NetworkMode, 64)
		c.RestartPolicy = strings.ToLower(shared.SanitizeHealthField(insp.HostConfig.RestartPolicy.Name, 32))
		if ports, portsTrunc := parseDockerInspectPorts(insp.NetworkSettings.Ports); len(ports) > 0 {
			c.Ports = ports
			c.PortsTruncated = portsTrunc
		}

		if len(insp.Mounts) > 0 {
			mounts := insp.Mounts
			if len(mounts) > dockerMaxMounts {
				c.MountsTruncated = true
				mounts = mounts[:dockerMaxMounts]
			}
			c.Mounts = make([]shared.HealthDockerMount, 0, len(mounts))
			for _, m := range mounts {
				c.Mounts = append(c.Mounts, shared.HealthDockerMount{
					Source:      shared.SanitizeHealthField(m.Source, 256),
					Destination: shared.SanitizeHealthField(m.Destination, 256),
					RW:          m.RW,
					Type:        shared.SanitizeHealthField(m.Type, 32),
				})
			}
		}

		var imageEnv []string
		if imgID := strings.TrimSpace(insp.Image); imgID != "" {
			if img, ierr := fetchImage(imgID); ierr != nil {
				c.InspectError = shared.SanitizeHealthField(ierr.Error(), healthMaxErrorRunes)
			} else if img != nil {
				imageEnv = img.Config.Env
				c.RepoTags = sanitizeStringList(img.RepoTags, dockerMaxRepoRefs, 256)
				c.RepoDigests = sanitizeStringList(img.RepoDigests, dockerMaxRepoRefs, 256)
				c.ImageOS = shared.SanitizeHealthField(img.OS, 32)
				c.ImageArch = shared.SanitizeHealthField(img.Architecture, 32)
				c.ImageVariant = shared.SanitizeHealthField(img.Variant, 32)
				if strings.TrimSpace(img.Descriptor.Digest) != "" {
					c.ImageStore = "containerd"
					var rawPullRepos []string
					if img.Identity != nil {
						for _, p := range img.Identity.Pull {
							if r := strings.TrimSpace(p.Repository); r != "" {
								rawPullRepos = append(rawPullRepos, r)
							}
						}
					}
					c.ImagePullRepos = sanitizeStringList(rawPullRepos, dockerMaxRepoRefs, 256)
					switch {
					case len(c.ImagePullRepos) > 0:
						c.ImageSource = "pull"
					case img.Identity != nil && len(img.Identity.Build) > 0:
						c.ImageSource = "build"
					default:
						c.ImageSource = "unknown"
					}
				} else {
					c.ImageStore = "classic"
				}
				if ts := strings.TrimSpace(img.Created); ts != "" {
					if t, perr := time.Parse(time.RFC3339Nano, ts); perr == nil {
						u := t.UTC()
						c.ImageCreatedAt = &u
					} else if t, perr := time.Parse(time.RFC3339, ts); perr == nil {
						u := t.UTC()
						c.ImageCreatedAt = &u
					}
				}
			}
		}

		c.VersionEnv = extractAllowedVersionEnv(imageEnv, insp.Config.Env)
		containers = append(containers, c)
	}

	slices.SortFunc(containers, func(a, b shared.HealthDockerContainer) int {
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.ID, b.ID)
	})
	df.Containers = containers
}

func sanitizeStringList(list []string, maxItems, maxRunes int) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(list), maxItems))
	for _, s := range list {
		clean := shared.SanitizeHealthField(s, maxRunes)
		if clean == "" {
			continue
		}
		out = append(out, clean)
		if len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
