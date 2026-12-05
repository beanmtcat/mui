package agent

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mui/internal/shared"
)

const (
	idsDiskStateVersion    = 1
	idsJournalMaxLines     = 500
	idsFileMaxBytesPerPoll = 512 * 1024
	idsFileMaxLineBytes    = 64 * 1024
	idsFileMaxLinesPerPoll = 500
	idsMaxLoginsPerBatch   = 50
	idsMaxFailsPerBatch    = 100
	idsMaxPortsPerBatch    = 50
	idsSourceReprobeAfter  = 10 * time.Minute
)

var defaultAuthLogPaths = []string{
	"/var/log/auth.log",
	"/var/log/secure",
	"/var/log/messages",
}

type idsDiskState struct {
	Version              int                    `json:"version"`
	LogSource            string                 `json:"logSource,omitempty"`
	JournalCursor        string                 `json:"journalCursor,omitempty"`
	JournalSinceUnix     int64                  `json:"journalSinceUnix,omitempty"`
	FilePath             string                 `json:"filePath,omitempty"`
	FileInode            uint64                 `json:"fileInode,omitempty"`
	FileOffset           int64                  `json:"fileOffset,omitempty"`
	FileSkippingLongLine bool                   `json:"fileSkippingLongLine,omitempty"`
	BaselineReady        bool                   `json:"baselineReady"`
	BaselinePorts        []shared.IDSListenPort `json:"baselinePorts,omitempty"`
	KnownPorts           []int                  `json:"knownPorts,omitempty"`
}

type idsCollector struct {
	mu                 sync.Mutex
	statePath          string
	loaded             bool
	state              idsDiskState
	lastPollUnix       int64
	lastSourceProbe    time.Time
	baselineSentToHost bool

	runCmd         func(name string, args ...string) (string, error)
	isOpenRC       func() bool
	authLogPaths   []string
	managedPorts   func() map[int]bool
	detectSSHPorts func() map[int]bool
	now            func() time.Time
}

func newIDSCollector(statePath string, runCmd func(string, ...string) (string, error), isOpenRC func() bool, managedPorts func() map[int]bool) *idsCollector {
	return &idsCollector{
		statePath:    statePath,
		runCmd:       runCmd,
		isOpenRC:     isOpenRC,
		authLogPaths: defaultAuthLogPaths,
		managedPorts: managedPorts,
		detectSSHPorts: func() map[int]bool {
			ports, err := detectSSHPorts(runCmd)
			if err != nil {
				return nil
			}
			return ports
		},
		now: time.Now,
	}
}

func (c *idsCollector) loadStateLocked() {
	if c.loaded {
		return
	}
	c.loaded = true
	c.state = idsDiskState{Version: idsDiskStateVersion}
	if c.statePath == "" {
		return
	}
	raw, err := os.ReadFile(c.statePath)
	if err != nil {
		return
	}
	var st idsDiskState
	if err := json.Unmarshal(raw, &st); err == nil && st.Version == idsDiskStateVersion {
		c.state = st
	}
}

func (c *idsCollector) saveStateLocked() error {
	if c.statePath == "" {
		return nil
	}
	c.state.Version = idsDiskStateVersion
	if err := os.MkdirAll(filepath.Dir(c.statePath), 0750); err != nil {
		return err
	}
	raw, err := json.Marshal(c.state)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.statePath, raw, 0600)
}

func (c *idsCollector) Poll() shared.IDSReport {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.loadStateLocked()
	now := c.now().UTC()
	report := shared.IDSReport{SentAt: now}
	dirty := false

	// 1. Collect SSH logins & failure counts incrementally.
	logins, fails, logDirty := c.pollSSHLogsLocked(now)
	dirty = dirty || logDirty
	report.LogSource = c.state.LogSource
	if len(logins) > idsMaxLoginsPerBatch {
		logins = logins[len(logins)-idsMaxLoginsPerBatch:]
	}
	report.SSHLogins = logins
	report.SSHFails = capIDSFails(fails, idsMaxFailsPerBatch)

	// 2. Collect listening TCP ports and compare against persistent baseline / known set.
	baselineReported, baselinePorts, suspicious, portDirty := c.pollPortsLocked()
	dirty = dirty || portDirty
	if baselineReported {
		report.BaselineReported = true
		report.BaselinePorts = baselinePorts
	}
	if len(suspicious) > idsMaxPortsPerBatch {
		suspicious = suspicious[:idsMaxPortsPerBatch]
	}
	report.SuspiciousPorts = suspicious

	c.lastPollUnix = now.Unix()
	if dirty {
		_ = c.saveStateLocked()
	}
	return report
}

func (c *idsCollector) pollSSHLogsLocked(now time.Time) (logins []shared.IDSSSHLogin, fails map[string]int64, dirty bool) {
	fails = map[string]int64{}

	// Choose or re-probe log source when not yet configured or unavailable.
	if c.state.LogSource == "" || c.state.LogSource == "none" {
		if c.state.LogSource == "none" && !c.lastSourceProbe.IsZero() && now.Sub(c.lastSourceProbe) < idsSourceReprobeAfter {
			return nil, nil, false
		}
		c.lastSourceProbe = now
		if c.tryInitJournaldLocked(now) {
			return nil, nil, true
		}
		if c.tryInitAuthFileLocked() {
			return nil, nil, true
		}
		if c.state.LogSource != "none" {
			c.state.LogSource = "none"
			return nil, nil, true
		}
		return nil, nil, false
	}

	if c.state.LogSource == "journald" {
		l, f, d, ok := c.readJournaldDeltaLocked(now)
		if ok {
			return l, f, d
		}
		// Journald became unavailable: fall back to text auth log if present.
		if c.tryInitAuthFileLocked() {
			return nil, nil, true
		}
		return nil, nil, false
	}

	l, f, d, ok := c.readAuthFileDeltaLocked(now)
	if ok {
		return l, f, d
	}
	// File disappeared permanently: try re-probing on next reprobe interval.
	if !c.lastSourceProbe.IsZero() && now.Sub(c.lastSourceProbe) < idsSourceReprobeAfter {
		return nil, nil, false
	}
	c.lastSourceProbe = now
	if c.tryInitJournaldLocked(now) {
		return nil, nil, true
	}
	if c.tryInitAuthFileLocked() {
		return nil, nil, true
	}
	return nil, nil, false
}

// tryInitJournaldLocked detects systemd journald using ONLY SYSLOG_IDENTIFIER
// (-t sshd -t sshd-session), never mixing -u which ANDs across fields and misses
// socket-activated ssh@...service units on Ubuntu 22.10+.
func (c *idsCollector) tryInitJournaldLocked(now time.Time) bool {
	if c.isOpenRC != nil && c.isOpenRC() {
		return false
	}
	// Cold start: grab the latest cursor without replaying historical logins.
	out, err := c.runCmd("journalctl", "-o", "json", "--no-pager", "-n", "1", "--show-cursor", "-t", "sshd", "-t", "sshd-session")
	if err != nil {
		return false
	}
	cur := extractLatestCursorFromJournalOutput(out)
	if cur == "" {
		// No sshd entries in journal yet; try tail cursor of the journal itself.
		if tailOut, tailErr := c.runCmd("journalctl", "-o", "json", "--no-pager", "-n", "1", "--show-cursor"); tailErr == nil {
			cur = extractLatestCursorFromJournalOutput(tailOut)
		}
	}
	c.state.LogSource = "journald"
	c.state.JournalCursor = cur
	if cur == "" {
		c.state.JournalSinceUnix = now.Unix()
	} else {
		c.state.JournalSinceUnix = 0
	}
	return true
}

func extractLatestCursorFromJournalOutput(out string) string {
	var last string
	for _, line := range strings.Split(out, "\n") {
		if cur, ok := parseJournaldCursorTrailer(line); ok {
			last = cur
			continue
		}
		if cur, _, _, ok := parseJournaldLine([]byte(line)); ok && cur != "" {
			last = cur
		}
	}
	return last
}

func (c *idsCollector) readJournaldDeltaLocked(now time.Time) (logins []shared.IDSSSHLogin, fails map[string]int64, dirty bool, ok bool) {
	fails = map[string]int64{}
	var out string
	var err error
	if c.state.JournalCursor != "" {
		out, err = c.runCmd("journalctl", "-o", "json", "--no-pager", "--show-cursor",
			"--after-cursor", c.state.JournalCursor,
			"-n", strconv.Itoa(idsJournalMaxLines),
			"-t", "sshd", "-t", "sshd-session")
		if err != nil {
			// Persisted cursor may have been vacuumed; recover with --since without losing recent events.
			since := c.lastPollUnix
			if since <= 0 {
				since = now.Add(-2 * time.Minute).Unix()
			}
			out, err = c.runCmd("journalctl", "-o", "json", "--no-pager", "--show-cursor",
				"--since", "@"+strconv.FormatInt(since, 10),
				"-n", strconv.Itoa(idsJournalMaxLines),
				"-t", "sshd", "-t", "sshd-session")
		}
	} else {
		since := c.state.JournalSinceUnix
		if since <= 0 {
			since = now.Unix()
		}
		out, err = c.runCmd("journalctl", "-o", "json", "--no-pager", "--show-cursor",
			"--since", "@"+strconv.FormatInt(since, 10),
			"-n", strconv.Itoa(idsJournalMaxLines),
			"-t", "sshd", "-t", "sshd-session")
	}
	if err != nil {
		return nil, nil, false, false
	}

	newCursor := c.state.JournalCursor
	for _, line := range strings.Split(out, "\n") {
		if cur, isTrailer := parseJournaldCursorTrailer(line); isTrailer {
			newCursor = cur
			continue
		}
		cur, at, msg, parsed := parseJournaldLine([]byte(line))
		if !parsed {
			continue
		}
		if cur != "" {
			newCursor = cur
		}
		if msg == "" {
			continue
		}
		if at.IsZero() {
			at = now
		}
		login, failIP := parseSSHLogMessage(msg, at)
		if login != nil {
			logins = append(logins, *login)
		} else if failIP != "" {
			fails[failIP]++
		}
	}
	if newCursor != "" && newCursor != c.state.JournalCursor {
		c.state.JournalCursor = newCursor
		c.state.JournalSinceUnix = 0
		dirty = true
	}
	return logins, fails, dirty, true
}

func (c *idsCollector) tryInitAuthFileLocked() bool {
	for _, path := range c.authLogPaths {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		_ = f.Close()
		ino := statInode(info)
		c.state.LogSource = path
		c.state.FilePath = path
		c.state.FileInode = ino
		c.state.FileOffset = info.Size() // Cold start: begin at EOF, do not replay history.
		c.state.FileSkippingLongLine = false
		return true
	}
	return false
}

func (c *idsCollector) readAuthFileDeltaLocked(now time.Time) (logins []shared.IDSSSHLogin, fails map[string]int64, dirty bool, ok bool) {
	path := c.state.FilePath
	if path == "" {
		path = c.state.LogSource
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, false, false
	}
	ino := statInode(info)
	offset := c.state.FileOffset
	// Handle logrotate (inode changed) or truncation (size < offset).
	if (c.state.FileInode != 0 && ino != 0 && ino != c.state.FileInode) || info.Size() < offset {
		offset = 0
		if info.Size() > idsFileMaxBytesPerPoll {
			offset = info.Size() - idsFileMaxBytesPerPoll
		}
		c.state.FileInode = ino
		c.state.FileSkippingLongLine = false
		dirty = true
	}
	if info.Size() == offset {
		if c.state.FileOffset != offset {
			c.state.FileOffset = offset
			dirty = true
		}
		return nil, nil, dirty, true
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, dirty, false
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, nil, dirty, false
		}
	}

	fails = map[string]int64{}
	reader := io.LimitReader(f, idsFileMaxBytesPerPoll)
	br := bufio.NewReaderSize(reader, idsFileMaxLineBytes)
	linesRead := 0
	var consumed int64
	skipping := c.state.FileSkippingLongLine
	for linesRead < idsFileMaxLinesPerPoll {
		frag, err := br.ReadSlice('\n')
		if skipping {
			consumed += int64(len(frag))
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil {
				// Still inside the overlong line at EOF or the per-poll byte limit.
				break
			}
			// Reached the terminating '\n' of the overlong line.
			skipping = false
			linesRead++
			continue
		}

		if err == bufio.ErrBufferFull {
			// Overlong line (> idsFileMaxLineBytes): discard until '\n' or budget/EOF without parsing.
			consumed += int64(len(frag))
			skipping = true
			continue
		}
		if err != nil {
			// Incomplete trailing line (no '\n') at EOF or LimitReader boundary, or read error:
			// keep offset at the start of this partial line so the next poll reads it completely.
			break
		}

		consumed += int64(len(frag))
		linesRead++
		rawLine := frag[:len(frag)-1]
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		at, msg, matched := parseSyslogLine(string(rawLine), now)
		if matched {
			login, failIP := parseSSHLogMessage(msg, at)
			if login != nil {
				logins = append(logins, *login)
			} else if failIP != "" {
				fails[failIP]++
			}
		}
	}
	newOffset := offset + consumed
	if newOffset != c.state.FileOffset || ino != c.state.FileInode || skipping != c.state.FileSkippingLongLine {
		c.state.FileOffset = newOffset
		c.state.FileInode = ino
		c.state.FileSkippingLongLine = skipping
		dirty = true
	}
	return logins, fails, dirty, true
}

func statInode(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

func (c *idsCollector) pollPortsLocked() (baselineReported bool, baselinePorts []shared.IDSListenPort, suspicious []shared.IDSListenPort, dirty bool) {
	out, err := c.runCmd("ss", "-H", "-lntp")
	if err != nil {
		return false, nil, nil, false
	}
	listeners := parseNonLoopbackTCPListeners(out)
	whitelist := map[int]bool{}
	if c.detectSSHPorts != nil {
		for p := range c.detectSSHPorts() {
			whitelist[p] = true
		}
	}
	if c.managedPorts != nil {
		for p := range c.managedPorts() {
			whitelist[p] = true
		}
	}

	var unmanaged []shared.IDSListenPort
	for _, lp := range listeners {
		if whitelist[lp.Port] {
			continue
		}
		unmanaged = append(unmanaged, lp)
	}

	if !c.state.BaselineReady {
		c.state.BaselineReady = true
		c.state.BaselinePorts = unmanaged
		known := make([]int, 0, len(unmanaged))
		for _, lp := range unmanaged {
			known = append(known, lp.Port)
		}
		slices.Sort(known)
		c.state.KnownPorts = known
		c.baselineSentToHost = true
		return true, slices.Clone(c.state.BaselinePorts), nil, true
	}

	knownSet := make(map[int]bool, len(c.state.KnownPorts))
	for _, p := range c.state.KnownPorts {
		knownSet[p] = true
	}
	// Never remove closed ports from KnownPorts so restarting Docker containers
	// or other services will not re-alert; only genuinely never-seen ports alert.
	for _, lp := range unmanaged {
		if !knownSet[lp.Port] {
			suspicious = append(suspicious, lp)
			knownSet[lp.Port] = true
			c.state.KnownPorts = append(c.state.KnownPorts, lp.Port)
			dirty = true
		}
	}
	if dirty {
		slices.Sort(c.state.KnownPorts)
	}
	if !c.baselineSentToHost {
		c.baselineSentToHost = true
		return true, slices.Clone(c.state.BaselinePorts), suspicious, dirty
	}
	return false, nil, suspicious, dirty
}

func capIDSFails(counts map[string]int64, limit int) []shared.IDSSSHFail {
	if len(counts) == 0 {
		return nil
	}
	out := make([]shared.IDSSSHFail, 0, len(counts))
	for ip, n := range counts {
		if n > 0 {
			out = append(out, shared.IDSSSHFail{IP: ip, Count: n})
		}
	}
	slices.SortFunc(out, func(a, b shared.IDSSSHFail) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(a.IP, b.IP)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// managedPortsFromFiles reads panel-deployed node ports (including SnellPort)
// and forward ports from local disk without contacting the panel.
func managedPortsFromFiles(currentPath, forwardPath string) map[int]bool {
	ports := map[int]bool{}
	if raw, err := os.ReadFile(currentPath); err == nil {
		var st shared.DesiredState
		if json.Unmarshal(raw, &st) == nil {
			for _, n := range st.Nodes {
				if n.Node.Enabled && !n.Node.Deleting {
					if n.Node.Port > 0 {
						ports[n.Node.Port] = true
					}
					if n.Node.SnellPort > 0 {
						ports[n.Node.SnellPort] = true
					}
				}
			}
		}
	}
	if raw, err := os.ReadFile(forwardPath); err == nil {
		var rules []shared.ForwardRule
		if json.Unmarshal(raw, &rules) == nil {
			for _, r := range rules {
				if r.Enabled && !r.Deleting && r.Port > 0 {
					ports[r.Port] = true
				}
			}
		}
	}
	return ports
}
