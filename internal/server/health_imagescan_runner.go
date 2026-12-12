package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"mui/internal/shared"
)

const (
	defaultTrivyBinary         = "/usr/local/bin/trivy"
	imageScanPerImageTimout    = 10 * time.Minute
	imageScanErrRemoteNotFound = "镜像或对应平台摘要在远程仓库中不存在"
	imageScanErrRemoteFetch    = "无法从远程仓库获取镜像"
)

type imageScanRunRequest struct {
	ImageRef       string
	RegistryHost   string
	Platform       string
	TrivyURL       string
	TrivyToken     string
	DockerHubUser  string
	DockerHubPass  string
	ScanTmpBaseDir string
	TrivyCacheDir  string
}

type imageScanRunResponse struct {
	Result       shared.HealthImageScanResult
	TrivyVersion string
	DBUpdatedAt  time.Time
}

type imageScanRunner interface {
	Scan(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error)
	Version(ctx context.Context) string
}

type execTrivyRunner struct {
	binaryPath  string
	freeBytesFn func(dir string) (uint64, error)
}

func newExecTrivyRunner() *execTrivyRunner {
	return &execTrivyRunner{
		binaryPath:  defaultTrivyBinary,
		freeBytesFn: defaultDirFreeBytes,
	}
}

func (r *execTrivyRunner) trivyBin() string {
	if strings.TrimSpace(r.binaryPath) != "" {
		return r.binaryPath
	}
	return defaultTrivyBinary
}

func defaultDirFreeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// buildTrivyCommandArgs constructs the fixed argv passed to exec.CommandContext
// (never via a shell). ImageRef is re-verified not to start with "-" and placed
// strictly at the final positional slot.
func buildTrivyCommandArgs(req imageScanRunRequest, tmpDir, outPath string) ([]string, error) {
	parsed, err := parseAndValidateDigestReference(req.ImageRef)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(parsed.Canonical, "-") {
		return nil, errors.New("镜像引用格式无效")
	}
	if strings.TrimSpace(req.TrivyURL) == "" {
		return nil, errors.New("未配置 MUI_TRIVY_URL")
	}
	if strings.TrimSpace(req.Platform) == "" || strings.HasPrefix(req.Platform, "-") {
		return nil, errors.New("容器平台信息无效")
	}
	cacheDir := filepath.Join(tmpDir, "cache")
	return []string{
		"image",
		"--server", req.TrivyURL,
		"--token-header", trivyTokenHeaderName,
		"--image-src", "remote",
		"--platform", req.Platform,
		"--scanners", "vuln",
		"--skip-java-db-update",
		"--skip-files", "**/*.[jJ][aA][rR]",
		"--skip-files", "**/*.[wW][aA][rR]",
		"--skip-files", "**/*.[eE][aA][rR]",
		"--skip-files", "**/*.[pP][aA][rR]",
		"--list-all-pkgs=false",
		"--disable-telemetry",
		"--skip-version-check",
		"--quiet",
		"--no-progress",
		"--timeout", "10m",
		"--cache-dir", cacheDir,
		"--format", "json",
		"--output", outPath,
		parsed.Canonical,
	}, nil
}

// buildTrivyCommandEnv builds the minimal subprocess environment. It never
// inherits MUI_* variables from the panel process and only injects
// TRIVY_USERNAME / TRIVY_PASSWORD when scanning a docker.io image.
func buildTrivyCommandEnv(req imageScanRunRequest, tmpDir string) []string {
	pathVal := os.Getenv("PATH")
	if strings.TrimSpace(pathVal) == "" {
		pathVal = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"GOMEMLIMIT=384MiB",
	}
	if req.TrivyToken != "" {
		env = append(env, "TRIVY_TOKEN="+req.TrivyToken)
	}
	if req.RegistryHost == "docker.io" && req.DockerHubUser != "" && req.DockerHubPass != "" {
		env = append(env,
			"TRIVY_USERNAME="+req.DockerHubUser,
			"TRIVY_PASSWORD="+req.DockerHubPass,
		)
	}
	return env
}

func redactTrivySecrets(raw string, secrets ...string) string {
	s := raw
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return s
}

func redactTrivyError(raw string, secrets ...string) string {
	return shared.SanitizeHealthField(redactTrivySecrets(raw, secrets...), 240)
}

func (r *execTrivyRunner) Scan(ctx context.Context, req imageScanRunRequest) (imageScanRunResponse, error) {
	baseDir := strings.TrimSpace(req.ScanTmpBaseDir)
	if baseDir == "" {
		baseDir = defaultImageScanTmp
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return imageScanRunResponse{}, fmt.Errorf("准备扫描临时目录失败: %w", err)
	}
	freeFn := r.freeBytesFn
	if freeFn == nil {
		freeFn = defaultDirFreeBytes
	}
	if freeBytes, err := freeFn(baseDir); err == nil && freeBytes < minImageScanFreeBytes {
		return imageScanRunResponse{}, errors.New("面板扫描临时空间不足")
	}

	tmpDir, err := os.MkdirTemp(baseDir, "scan-*")
	if err != nil {
		return imageScanRunResponse{}, fmt.Errorf("创建扫描临时目录失败: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	outPath := filepath.Join(tmpDir, "result.json")
	args, err := buildTrivyCommandArgs(req, tmpDir, outPath)
	if err != nil {
		return imageScanRunResponse{}, err
	}

	cmd := exec.CommandContext(ctx, r.trivyBin(), args...)
	cmd.Env = buildTrivyCommandEnv(req, tmpDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second

	var stderr limitedBuffer
	stderr.limit = 8 << 10
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return imageScanRunResponse{}, errors.New("镜像扫描超时（超过 10 分钟）")
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return imageScanRunResponse{}, errors.New("镜像扫描已取消")
		}
		msg := redactTrivySecrets(stderr.String(), req.TrivyToken, req.DockerHubPass)
		if strings.TrimSpace(msg) == "" {
			msg = redactTrivySecrets(runErr.Error(), req.TrivyToken, req.DockerHubPass)
		}
		return imageScanRunResponse{}, fmt.Errorf("%s", shared.SanitizeHealthField(classifyTrivyErrorMessage(msg), 240))
	}

	fi, err := os.Stat(outPath)
	if err != nil {
		return imageScanRunResponse{}, errors.New("未生成扫描结果文件")
	}
	if fi.Size() > maxImageScanOutBytes {
		return imageScanRunResponse{}, errors.New("扫描结果过大")
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return imageScanRunResponse{}, errors.New("读取扫描结果失败")
	}
	parsed, err := parseTrivyScanJSON(raw)
	if err != nil {
		return imageScanRunResponse{}, err
	}
	return imageScanRunResponse{
		Result:       parsed,
		TrivyVersion: r.Version(ctx),
		DBUpdatedAt:  readTrivyDBUpdatedAt(req.TrivyCacheDir),
	}, nil
}

func (r *execTrivyRunner) Version(ctx context.Context) string {
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, r.trivyBin(), "--version")
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return parseTrivyVersionOutput(string(out))
}

func classifyTrivyErrorMessage(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "toomanyrequests") || strings.Contains(low, "too many requests") || strings.Contains(low, "rate limit"):
		return "镜像仓库拉取频率受限（可在体检设置中配置 Docker Hub 只读令牌）"
	case strings.Contains(low, "unauthenticated") && strings.Contains(low, "token"):
		return "Trivy 服务端鉴权失败，请检查 MUI_TRIVY_TOKEN 配置"
	case strings.Contains(low, "manifest unknown") || strings.Contains(low, "name unknown"):
		return imageScanErrRemoteNotFound
	case strings.Contains(low, "unauthorized") || strings.Contains(low, "denied"):
		return "镜像仓库拒绝访问（可能为私有镜像、凭据无效，或 Docker Hub 上该仓库已不存在）"
	case strings.Contains(low, "connection refused") || strings.Contains(low, "no such host") || strings.Contains(low, "dial tcp") || strings.Contains(low, "i/o timeout") || strings.Contains(low, "tls handshake timeout"):
		return "无法连接 Trivy 服务端或上游镜像仓库"
	case strings.Contains(low, "not found"):
		return imageScanErrRemoteNotFound
	case strings.Contains(low, "unable to find the specified image"):
		return imageScanErrRemoteFetch
	default:
		if strings.TrimSpace(msg) == "" {
			return "Trivy 扫描失败"
		}
		return msg
	}
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

// cleanupImageScanTmpDir removes any leftover scan-* directories under baseDir
// on panel startup.
func cleanupImageScanTmpDir(baseDir string) error {
	if strings.TrimSpace(baseDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "scan-") {
			_ = os.RemoveAll(filepath.Join(baseDir, entry.Name()))
		}
	}
	return nil
}
