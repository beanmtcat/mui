package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"mui/internal/shared"
)

// NOTE: All Debian 12 (Bookworm), Ubuntu 24.04 (Noble), and Alpine 3.22 command
// and file samples below are CONSTRUCTED according to each distribution's
// official OpenSSH, shadow/passwd, UFW, iproute2/BusyBox, systemd timedatectl,
// and OpenRC output formats (no live target hosts were queried during test authoring).

const (
	// Constructed Debian 12 (OpenSSH 9.2p1) sshd -T sample.
	sampleDebian12SSHD = `port 22
addressfamily any
listenaddress [::]:22
listenaddress 0.0.0.0:22
permitrootlogin prohibit-password
maxauthtries 6
permitemptypasswords no
passwordauthentication no
kbdinteractiveauthentication no
ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256
`

	// Constructed Ubuntu 24.04 (OpenSSH 9.6p1) sshd -T sample with password auth enabled.
	sampleUbuntu2404SSHD = `port 22
permitrootlogin yes
maxauthtries 8
permitemptypasswords no
passwordauthentication yes
kbdinteractiveauthentication no
ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-cbc
macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
`

	// Constructed Alpine 3.22 (OpenSSH 10.0p1) sshd -T sample.
	sampleAlpine322SSHD = `port 22
permitrootlogin prohibit-password
maxauthtries 4
permitemptypasswords no
passwordauthentication no
kbdinteractiveauthentication no
ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com
macs umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
`

	// Constructed Debian 12 /etc/passwd sample.
	sampleDebian12Passwd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
mui-agent:x:998:998::/var/lib/mui-agent:/usr/sbin/nologin
debian:x:1000:1000:Debian:/home/debian:/bin/bash
`

	// Constructed Ubuntu 24.04 /etc/passwd sample.
	sampleUbuntu2404Passwd = `root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:nonexistent:/nonexistent:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
`

	// Constructed Alpine 3.22 /etc/passwd sample.
	sampleAlpine322Passwd = `root:x:0:0:root:/root:/bin/ash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
nobody:x:65534:65534:nobody:/:/sbin/nologin
ops:x:1000:1000:Ops:/home/ops:/bin/sh
`

	// Constructed /etc/shadow samples (fake hashes only).
	sampleDebian12Shadow = `root:$y$j9T$FakeSaltHere$FakeHashShouldNeverLeak1234567890:19800:0:99999:7:::
daemon:*:19800:0:99999:7:::
sshd:!:19800::::::
debian:$6$FakeSalt$FakeHashValue:19800:0:99999:7:::
`
	sampleUbuntu2404Shadow = `root:!:19850:0:99999:7:::
ubuntu:$y$j9T$FakeSalt$FakeHashValue:19850:0:99999:7:::
guest::19850:0:99999:7:::
`
	sampleAlpine322Shadow = `root:$6$FakeAlpineSalt$FakeHashValue:20100:0:::::
nobody:!:0:0:99999:7:::
ops::20100:0:99999:7:::
`

	// Constructed UFW status verbose samples.
	sampleDebian12UFW = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # mui-ssh
443/tcp                    ALLOW IN    Anywhere                   # mui-node-1
3306/tcp                   ALLOW IN    10.0.0.0/8
22/tcp (v6)                ALLOW IN    Anywhere (v6)              # mui-ssh
443/tcp (v6)               ALLOW IN    Anywhere (v6)              # mui-node-1
`
	sampleUbuntu2404UFW = `Status: active
Logging: on (low)
Default: allow (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
OpenSSH                    ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
8000:8010/tcp on eth0      ALLOW IN    Anywhere
6379/tcp                   DENY IN     Anywhere
3306/tcp                   ALLOW OUT   Anywhere
Anywhere on lo             ALLOW IN    Anywhere
`
	sampleAlpine322UFWInactive = `Status: inactive
`

	// Constructed timedatectl status samples.
	sampleDebian12Timedatectl = `               Local time: Sat 2026-12-06 05:00:00 UTC
           Universal time: Sat 2026-12-06 05:00:00 UTC
                 RTC time: Sat 2026-12-06 05:00:00
                Time zone: Etc/UTC (UTC, +0000)
System clock synchronized: yes
              NTP service: active
          RTC in local TZ: no
`
	sampleUbuntu2404TimedatectlUnsynced = `               Local time: Sat 2026-12-06 05:00:00 UTC
           Universal time: Sat 2026-12-06 05:00:00 UTC
                 RTC time: Sat 2026-12-06 05:00:00
                Time zone: Etc/UTC (UTC, +0000)
System clock synchronized: no
              NTP service: inactive
          RTC in local TZ: no
`

	// Constructed BusyBox Alpine 3.22 netstat -lntp sample.
	sampleAlpine322Netstat = `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      101/sshd: /usr/sbin
tcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN      202/redis-server
tcp        0      0 0.0.0.0:3306            0.0.0.0:*               LISTEN      303/mariadbd
tcp        0      0 :::22                   :::*                    LISTEN      101/sshd: /usr/sbin
tcp        0      0 :::2375                 :::*                    LISTEN      404/dockerd
`
)

func TestParseSSHDTestAcrossDistros(t *testing.T) {
	t.Run("Debian 12 constructed sample", func(t *testing.T) {
		m := parseSSHDTest(sampleDebian12SSHD)
		if m["permitemptypasswords"] != "no" || m["permitrootlogin"] != "prohibit-password" || m["maxauthtries"] != "6" {
			t.Fatalf("unexpected debian sshd map: %#v", m)
		}
		if _, exists := m["port"]; exists {
			t.Fatalf("irrelevant key 'port' should not be retained: %#v", m)
		}
	})
	t.Run("Ubuntu 24.04 constructed sample", func(t *testing.T) {
		m := parseSSHDTest(sampleUbuntu2404SSHD)
		if m["permitrootlogin"] != "yes" || m["passwordauthentication"] != "yes" || m["maxauthtries"] != "8" {
			t.Fatalf("unexpected ubuntu sshd map: %#v", m)
		}
		if !strings.Contains(m["ciphers"], "aes128-cbc") {
			t.Fatalf("expected weak cipher parsed: %#v", m["ciphers"])
		}
	})
	t.Run("Alpine 3.22 constructed sample", func(t *testing.T) {
		m := parseSSHDTest(sampleAlpine322SSHD)
		if m["permitrootlogin"] != "prohibit-password" || m["passwordauthentication"] != "no" || m["maxauthtries"] != "4" {
			t.Fatalf("unexpected alpine sshd map: %#v", m)
		}
	})
}

func TestParsePasswdAcrossDistros(t *testing.T) {
	for _, tc := range []struct {
		name      string
		raw       string
		wantUsers []string
	}{
		{"Debian 12", sampleDebian12Passwd, []string{"root", "debian"}},
		{"Ubuntu 24.04", sampleUbuntu2404Passwd, []string{"root", "ubuntu"}},
		{"Alpine 3.22", sampleAlpine322Passwd, []string{"root", "ops"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users, truncated := parsePasswd(tc.raw)
			if truncated {
				t.Fatalf("expected non-truncated passwd")
			}
			var login []string
			for _, u := range users {
				if isInteractiveShell(u.Shell) {
					login = append(login, u.Name)
				}
				if u.Name == "root" && !u.IsRoot {
					t.Fatalf("expected root.IsRoot=true")
				}
			}
			if strings.Join(login, ",") != strings.Join(tc.wantUsers, ",") {
				t.Fatalf("login users=%v, want %v", login, tc.wantUsers)
			}
		})
	}
}

func TestParseShadowEmptyPasswordsNeverLeaksHashes(t *testing.T) {
	if got := parseShadowEmptyPasswords(sampleDebian12Shadow); len(got) != 0 {
		t.Fatalf("debian shadow should have 0 empty passwords, got %v", got)
	}
	if got := parseShadowEmptyPasswords(sampleUbuntu2404Shadow); len(got) != 1 || got[0] != "guest" {
		t.Fatalf("ubuntu shadow got %v, want [guest]", got)
	}
	if got := parseShadowEmptyPasswords(sampleAlpine322Shadow); len(got) != 1 || got[0] != "ops" {
		t.Fatalf("alpine shadow got %v, want [ops]", got)
	}
}

func TestForgedUsernameSanitization(t *testing.T) {
	longName := strings.Repeat("a", 120)
	longCJK := strings.Repeat("测", 80)

	cases := []struct {
		name      string
		raw       string
		wantNoCtl bool
		maxRunes  int
	}{
		{"spaces", "evil   user", true, 64},
		{"newlines and tabs", "alice\r\nbob\tcharlie", true, 64},
		{"ansi escape", "\x1b[31mroot\x1b[0m", true, 64},
		{"nul and bell", "back\x00door\x07\x1f", true, 64},
		{"overlong ascii", longName, true, 64},
		{"overlong utf8", longCJK, true, 64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shared.SanitizeHealthField(tc.raw, tc.maxRunes)
			if utf8.RuneCountInString(got) > tc.maxRunes {
				t.Fatalf("sanitized length %d exceeds %d: %q", utf8.RuneCountInString(got), tc.maxRunes, got)
			}
			for _, r := range got {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("control char %U survived in %q", r, got)
				}
			}
		})
	}

	// Verify forged UID 0 usernames like "root " or "root\x07" are NOT treated as real root.
	forgedPasswd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"root :x:0:0:fake:/root:/bin/bash",
		"root\x07:x:0:0:fake2:/root:/bin/bash",
		"evil\x1b[31m\tuser\x00:x:1001:1001::/home/e:/bin/sh",
		longName + ":x:1002:1002::/home/l:/bin/bash",
	}, "\n")
	users, _ := parsePasswd(forgedPasswd)
	if len(users) != 5 {
		t.Fatalf("expected 5 parsed users, got %d", len(users))
	}
	if !users[0].IsRoot {
		t.Fatalf("real root must have IsRoot=true")
	}
	if users[1].IsRoot || users[2].IsRoot {
		t.Fatalf("forged root entries must have IsRoot=false: %+v %+v", users[1], users[2])
	}
	if strings.ContainsAny(users[3].Name, "\x1b\x00\t\n\r") {
		t.Fatalf("forged username not sanitized: %q", users[3].Name)
	}
	if utf8.RuneCountInString(users[4].Name) != healthMaxNameRunes {
		t.Fatalf("overlong username length=%d, want %d", utf8.RuneCountInString(users[4].Name), healthMaxNameRunes)
	}

	// Forged empty-password username in /etc/shadow must also be cleaned.
	forgedShadow := "bad\x1b[31m\tuser\x00::19800:0:99999:7:::\n" + longName + "::19800::::::\n"
	emptyUsers := parseShadowEmptyPasswords(forgedShadow)
	if len(emptyUsers) != 2 {
		t.Fatalf("expected 2 empty shadow users, got %v", emptyUsers)
	}
	for _, u := range emptyUsers {
		if utf8.RuneCountInString(u) > healthMaxNameRunes || strings.ContainsAny(u, "\x1b\x00\t\n\r") {
			t.Fatalf("shadow username not cleanly sanitized: %q", u)
		}
	}
}

func TestParseUFWStatusVerboseAcrossDistros(t *testing.T) {
	t.Run("Debian 12 active deny", func(t *testing.T) {
		status, defIn, defOut, defRouted, rules, unparsed := parseUFWStatusVerbose(sampleDebian12UFW)
		if unparsed != 0 {
			t.Fatalf("unexpected unparsed count: %d", unparsed)
		}
		if status != "active" || defIn != "deny" || defOut != "allow" || defRouted != "disabled" {
			t.Fatalf("got status=%q in=%q out=%q routed=%q", status, defIn, defOut, defRouted)
		}
		if len(rules) != 5 {
			t.Fatalf("expected 5 rules, got %d: %#v", len(rules), rules)
		}
		if rules[2].PortFrom != 3306 || rules[2].From != "10.0.0.0/8" || rules[2].V6 {
			t.Fatalf("unexpected mysql rule: %+v", rules[2])
		}
		if !rules[3].V6 || rules[3].From != "Anywhere" {
			t.Fatalf("unexpected v6 ssh rule: %+v", rules[3])
		}
	})

	t.Run("Ubuntu 24.04 multiport range deny out lo", func(t *testing.T) {
		status, defIn, _, _, rules, unparsed := parseUFWStatusVerbose(sampleUbuntu2404UFW)
		if unparsed != 0 {
			t.Fatalf("unexpected unparsed count: %d", unparsed)
		}
		if status != "active" || defIn != "allow" {
			t.Fatalf("got status=%q defIn=%q", status, defIn)
		}
		// 80,443/tcp expands into 2 rules -> total 7 rules.
		if len(rules) != 7 {
			t.Fatalf("expected 7 rules after multiport expansion, got %d: %#v", len(rules), rules)
		}
		if rules[0].App != "OpenSSH" {
			t.Fatalf("expected OpenSSH app rule: %+v", rules[0])
		}
		if rules[1].PortFrom != 80 || rules[2].PortFrom != 443 {
			t.Fatalf("expected 80 and 443 rules: %+v %+v", rules[1], rules[2])
		}
		if rules[3].PortFrom != 8000 || rules[3].PortTo != 8010 {
			t.Fatalf("expected 8000:8010 range: %+v", rules[3])
		}
		if rules[4].Action != "DENY" || rules[4].PortFrom != 6379 {
			t.Fatalf("expected 6379 DENY: %+v", rules[4])
		}
		if rules[5].Direction != "OUT" || rules[5].PortFrom != 3306 {
			t.Fatalf("expected 3306 OUT: %+v", rules[5])
		}
		if !rules[6].AllPorts || !strings.Contains(rules[6].To, "on lo") {
			t.Fatalf("expected Anywhere on lo: %+v", rules[6])
		}
	})

	t.Run("Alpine 3.22 inactive", func(t *testing.T) {
		status, defIn, _, _, rules, _ := parseUFWStatusVerbose(sampleAlpine322UFWInactive)
		if status != "inactive" || defIn != "" || len(rules) != 0 {
			t.Fatalf("unexpected inactive parse: status=%q defIn=%q rules=%d", status, defIn, len(rules))
		}
	})
}

func TestParseTimedatectlAndOpenRC(t *testing.T) {
	synced, svc, _ := parseTimedatectl(sampleDebian12Timedatectl)
	if synced == nil || !*synced || svc != "active" {
		t.Fatalf("debian timedatectl got synced=%v svc=%q", synced, svc)
	}
	synced, svc, _ = parseTimedatectl(sampleUbuntu2404TimedatectlUnsynced)
	if synced == nil || *synced || svc != "inactive" {
		t.Fatalf("ubuntu timedatectl got synced=%v svc=%q", synced, svc)
	}
	synced, svc, _ = parseTimedatectl("NTPSynchronized=yes\nNTP=yes\n")
	if synced == nil || !*synced || svc != "active" {
		t.Fatalf("timedatectl show got synced=%v svc=%q", synced, svc)
	}

	if running, known := parseOpenRCServiceStatus(" * status: started\n", nil); !running || !known {
		t.Fatalf("openrc started got running=%v known=%v", running, known)
	}
	if running, known := parseOpenRCServiceStatus(" * status: stopped\n", errors.New("exit 3")); running || !known {
		t.Fatalf("openrc stopped got running=%v known=%v", running, known)
	}
	if running, known := parseOpenRCServiceStatus("rc-service: service `ntpd' does not exist\n", errors.New("exit 1")); running || !known {
		t.Fatalf("openrc missing got running=%v known=%v", running, known)
	}
}

func TestParseSudoersContent(t *testing.T) {
	content := `# comment NOPASSWD: ALL
Defaults env_reset
root ALL=(ALL:ALL) ALL
deploy ALL=(ALL) \
    NOPASSWD: /usr/bin/systemctl reload nginx # inline comment
%wheel ALL=(ALL) NOPASSWD: ALL
`
	rules, trunc := parseSudoersContent("/etc/sudoers.d/deploy", content)
	if trunc {
		t.Fatalf("expected trunc=false, got true")
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 NOPASSWD rules, got %d: %#v", len(rules), rules)
	}
	if !strings.Contains(rules[0].Line, "NOPASSWD: /usr/bin/systemctl reload nginx") || strings.Contains(rules[0].Line, "inline comment") {
		t.Fatalf("unexpected first rule: %+v", rules[0])
	}
	if !strings.Contains(rules[1].Line, "%wheel") {
		t.Fatalf("unexpected second rule: %+v", rules[1])
	}
}

func TestParseNetstatTCPListeners(t *testing.T) {
	got := parseNetstatTCPListeners(sampleAlpine322Netstat)
	// Preserves distinct address families on port 22 (0.0.0.0 + ::) plus 2375 and 3306.
	if len(got) != 4 {
		t.Fatalf("expected 4 non-loopback entries (22 v4, 22 v6, 2375 v6, 3306 v4), got %d: %#v", len(got), got)
	}
	if got[0].Port != 22 || got[0].Address != "0.0.0.0" ||
		got[1].Port != 22 || got[1].Address != "::" ||
		got[2].Port != 2375 || got[2].Address != "::" ||
		got[3].Port != 3306 || got[3].Address != "0.0.0.0" {
		t.Fatalf("unexpected listeners: %#v", got)
	}
}

type fakeHealthEnv struct {
	bins       map[string]string
	runs       map[string]struct{ out string; err error }
	runCalls   []fakeHealthRunCall
	files      map[string]string
	keyReads   map[string]healthKeyFileRead
	useRealFS  bool
	fileSizes  map[string]int64
	fsFree     map[string]fakeFSFree
	modTimes   map[string]time.Time
	dirs       map[string][]string
	exists     map[string]bool
	posixLocks map[string]bool
	procLocks  map[string]bool
	stateDir   string
	now        time.Time
	kernelRel  string
	openRC       bool
	procs        []string
	procPIDs     []string
	links        map[string]string
	selfExe         string
	dockerSocket    string
	nonLoopbackAddr func(ipv6 bool) string
	probeRedis      func(ctx context.Context, localAddr, targetAddr string, port int) string
	filePerms       map[string]os.FileMode
	dirPerms        map[string]os.FileMode
	aptChowned      map[string]bool
	removedPaths    []string
	removeErrs      map[string]error
	onRun           func(call fakeHealthRunCall)
}

type fakeFSFree struct {
	avail uint64
	dev   uint64
	err   error
}

type fakeHealthRunCall struct {
	Timeout time.Duration
	Env     []string
	Name    string
	Args    []string
}

func (f *fakeHealthEnv) LookPath(name string) (string, error) {
	if p, ok := f.bins[name]; ok {
		return p, nil
	}
	return "", fs.ErrNotExist
}

func (f *fakeHealthEnv) Run(ctx context.Context, name string, args ...string) (string, error) {
	return f.RunWithOptions(ctx, healthScanCommandTimeout, nil, name, args...)
}

func (f *fakeHealthEnv) RunWithOptions(_ context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	out, _, err := f.RunWithLimit(context.Background(), timeout, healthMaxOutputBytes, extraEnv, name, args...)
	return out, err
}

func (f *fakeHealthEnv) RunWithLimit(_ context.Context, timeout time.Duration, maxBytes int, extraEnv []string, name string, args ...string) (string, bool, error) {
	call := fakeHealthRunCall{
		Timeout: timeout,
		Env:     append([]string(nil), extraEnv...),
		Name:    name,
		Args:    append([]string(nil), args...),
	}
	f.runCalls = append(f.runCalls, call)
	if f.onRun != nil {
		f.onRun(call)
	}
	key := name + " " + strings.Join(args, " ")
	if r, ok := f.runs[key]; ok {
		out := r.out
		truncated := false
		if maxBytes > 0 && len(out) > maxBytes {
			truncated = true
			if len(out) > maxBytes+1 {
				out = out[:maxBytes+1]
			}
		}
		return out, truncated, r.err
	}
	return "", false, errors.New("unexpected command: " + key)
}

func (f *fakeHealthEnv) ListProcPIDs() ([]string, error) {
	if len(f.procPIDs) > 0 {
		return append([]string(nil), f.procPIDs...), nil
	}
	seen := map[string]bool{}
	var out []string
	for p := range f.files {
		if !strings.HasPrefix(p, "/proc/") {
			continue
		}
		rest := strings.TrimPrefix(p, "/proc/")
		pid, _, ok := strings.Cut(rest, "/")
		if !ok || pid == "" {
			continue
		}
		if _, err := strconv.Atoi(pid); err == nil && !seen[pid] {
			seen[pid] = true
			out = append(out, pid)
		}
	}
	return out, nil
}

func (f *fakeHealthEnv) ReadFile(path string) ([]byte, error) {
	if s, ok := f.files[path]; ok {
		return []byte(s), nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeHealthEnv) ReadRegularFileLimit(path string, maxBytes int64) ([]byte, error) {
	b, err := f.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(b)) > maxBytes {
		return b[:maxBytes], nil
	}
	return b, nil
}

func (f *fakeHealthEnv) ReadAuthorizedKeyFile(path string, maxBytes int64) healthKeyFileRead {
	if r, ok := f.keyReads[path]; ok {
		return r
	}
	if f.useRealFS {
		return readAuthorizedKeyFileOS(path, maxBytes)
	}
	s, ok := f.files[path]
	if !ok {
		return healthKeyFileRead{Missing: true}
	}
	b := []byte(s)
	size := int64(len(b))
	oversized := maxBytes > 0 && size > maxBytes
	if oversized {
		b = b[:maxBytes]
	}
	return healthKeyFileRead{
		Data:      b,
		Size:      size,
		Oversized: oversized,
	}
}

func (f *fakeHealthEnv) ReadDir(path string) ([]string, error) {
	if d, ok := f.dirs[path]; ok {
		return d, nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeHealthEnv) StatExists(path string) bool { return f.exists[path] }

func (f *fakeHealthEnv) StatSize(path string) (int64, bool) {
	if sz, ok := f.fileSizes[path]; ok {
		return sz, true
	}
	if s, ok := f.files[path]; ok {
		return int64(len(s)), true
	}
	return 0, false
}

func (f *fakeHealthEnv) StatModTime(path string) (time.Time, bool) {
	if t, ok := f.modTimes[path]; ok {
		return t, true
	}
	return time.Time{}, false
}

func (f *fakeHealthEnv) StatFSFree(path string) (uint64, uint64, error) {
	if fsInfo, ok := f.fsFree[path]; ok {
		return fsInfo.avail, fsInfo.dev, fsInfo.err
	}
	return 0, 0, fs.ErrNotExist
}

func (f *fakeHealthEnv) MkdirAll(path string, perm os.FileMode) error {
	if f.exists == nil {
		f.exists = map[string]bool{}
	}
	if f.dirPerms == nil {
		f.dirPerms = map[string]os.FileMode{}
	}
	f.exists[path] = true
	f.dirPerms[path] = perm
	return nil
}

func (f *fakeHealthEnv) WriteFile(path string, data []byte, perm os.FileMode) error {
	if f.files == nil {
		f.files = map[string]string{}
	}
	if f.filePerms == nil {
		f.filePerms = map[string]os.FileMode{}
	}
	f.files[path] = string(data)
	f.filePerms[path] = perm
	return nil
}

func (f *fakeHealthEnv) Remove(path string) error {
	f.removedPaths = append(f.removedPaths, path)
	if err, ok := f.removeErrs[path]; ok {
		return err
	}
	delete(f.files, path)
	delete(f.filePerms, path)
	return nil
}

func (f *fakeHealthEnv) ChownAPT(path string) error {
	if f.aptChowned == nil {
		f.aptChowned = map[string]bool{}
	}
	f.aptChowned[path] = true
	return nil
}

func (f *fakeHealthEnv) StateDir() string {
	if f.stateDir != "" {
		return f.stateDir
	}
	return "/tmp/fake-health-state"
}

func (f *fakeHealthEnv) Now() time.Time {
	if !f.now.IsZero() {
		return f.now
	}
	return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
}

func (f *fakeHealthEnv) KernelRelease() (string, error) {
	if f.kernelRel != "" {
		return f.kernelRel, nil
	}
	return "", fs.ErrNotExist
}

func (f *fakeHealthEnv) CheckPOSIXLock(path string) (bool, error) {
	return f.posixLocks[path], nil
}

func (f *fakeHealthEnv) CheckProcLock(path string) (bool, error) {
	return f.procLocks[path], nil
}

func (f *fakeHealthEnv) IsOpenRC() bool { return f.openRC }
func (f *fakeHealthEnv) RunningProcesses() ([]string, error) {
	return f.procs, nil
}
func (f *fakeHealthEnv) ReadLink(path string) (string, error) {
	if target, ok := f.links[path]; ok {
		return target, nil
	}
	return "", fs.ErrNotExist
}
func (f *fakeHealthEnv) SelfExePath() string { return f.selfExe }
func (f *fakeHealthEnv) FindDockerSocket() string {
	return f.dockerSocket
}
func (f *fakeHealthEnv) NonLoopbackAddr(ipv6 bool) string {
	if f.nonLoopbackAddr != nil {
		return f.nonLoopbackAddr(ipv6)
	}
	return ""
}
func (f *fakeHealthEnv) ProbeRedis(ctx context.Context, localAddr, targetAddr string, port int) string {
	if f.probeRedis != nil {
		return f.probeRedis(ctx, localAddr, targetAddr, port)
	}
	return probeRedisTCPFrom(ctx, localAddr, targetAddr, port)
}

func TestCollectHealthFactsCommandErrorsAndAlpine(t *testing.T) {
	env := &fakeHealthEnv{
		bins: map[string]string{
			"sshd":       "/usr/sbin/sshd",
			"ufw":        "/usr/sbin/ufw",
			"netstat":    "/bin/netstat",
			"rc-service": "/sbin/rc-service",
		},
		runs: map[string]struct{ out string; err error }{
			"/usr/sbin/sshd -T":                          {out: sampleAlpine322SSHD},
			"/usr/sbin/sshd -T -C user=root,host=,addr=": {err: errors.New("sshd timeout")},
			"/usr/sbin/ufw status verbose":               {out: sampleAlpine322UFWInactive},
			"/bin/netstat -lntp":                         {out: sampleAlpine322Netstat},
			"/sbin/rc-service chronyd status":            {out: " * status: started\n"},
		},
		files: map[string]string{
			"/etc/os-release": "ID=alpine\nVERSION_ID=3.22.0\nPRETTY_NAME=\"Alpine Linux v3.22\"\n",
			"/etc/passwd":     sampleAlpine322Passwd,
			"/etc/shadow":     sampleAlpine322Shadow,
		},
		exists: map[string]bool{},
		openRC: true,
	}

	facts := collectHealthFacts(context.Background(), env)
	if facts.OSFamily != "alpine" || facts.InitSystem != "openrc" {
		t.Fatalf("unexpected os/init: %+v", facts)
	}
	if facts.Errors["ssh_root"] == "" {
		t.Fatalf("expected ssh_root error recorded when -C fails")
	}
	if facts.Accounts == nil || !facts.Accounts.SudoersChecked || facts.Accounts.SudoersInstalled {
		t.Fatalf("alpine without sudo should mark sudoersInstalled=false: %+v", facts.Accounts)
	}
	if facts.System == nil || facts.System.TimeSynchronized == nil || !*facts.System.TimeSynchronized {
		t.Fatalf("expected chronyd time sync true: %+v", facts.System)
	}
	// Ensure no password hash from /etc/shadow ever appears in serialized facts.
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	if strings.Contains(string(raw), "FakeAlpineSalt") || strings.Contains(string(raw), "FakeHashValue") {
		t.Fatalf("password hash leaked into HealthFacts JSON!")
	}
}

func TestTrimHealthUploadEnforces256KB(t *testing.T) {
	users := make([]shared.HealthPasswdUser, 0, 500)
	for i := 0; i < 500; i++ {
		users = append(users, shared.HealthPasswdUser{
			Name:  strings.Repeat("u", 60),
			UID:   1000 + i,
			Shell: "/usr/sbin/nologin",
		})
	}
	rules := make([]shared.HealthUFWRule, 0, 300)
	for i := 0; i < 300; i++ {
		rules = append(rules, shared.HealthUFWRule{
			To: strings.Repeat("x", 90), Action: "ALLOW", Direction: "IN", From: strings.Repeat("y", 90),
		})
	}
	upload := shared.HealthScanUpload{
		JobID: "job-1",
		Facts: shared.HealthFacts{
			Accounts: &shared.HealthAccountFacts{PasswdRead: true, Users: users},
			Exposure: &shared.HealthExposureFacts{UFWRules: rules},
		},
	}
	trimHealthUpload(&upload, 64*1024)
	raw, err := json.Marshal(upload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) > 64*1024 {
		t.Fatalf("expected trimmed payload <= 64KB, got %d bytes", len(raw))
	}
}

func TestParseSSHDTestIgnoresStderrWarnings(t *testing.T) {
	// Combined stdout+stderr containing OpenSSH deprecation warnings before real directives.
	merged := `/etc/ssh/sshd_config line 42: Deprecated option UsePrivilegeSeparation
/etc/ssh/sshd_config line 61: Deprecated option ChallengeResponseAuthentication
Deprecated option RSAAuthentication
ChallengeResponseAuthentication is deprecated, use KbdInteractiveAuthentication
reprocess config line 12: Deprecated option KeyRegenerationInterval
permitemptypasswords no
permitrootlogin prohibit-password
passwordauthentication no
kbdinteractiveauthentication no
challengeresponseauthentication no
maxauthtries 4
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
`
	m := parseSSHDTest(merged)
	if m["challengeresponseauthentication"] != "no" {
		t.Fatalf("deprecation warning corrupted challengeresponseauthentication: got %q", m["challengeresponseauthentication"])
	}
	if m["permitemptypasswords"] != "no" || m["permitrootlogin"] != "prohibit-password" || m["passwordauthentication"] != "no" || m["maxauthtries"] != "4" {
		t.Fatalf("unexpected parsed sshd map: %#v", m)
	}
	if len(m) != 7 {
		t.Fatalf("warning lines leaked into parsed map (want 7 keys, got %d): %#v", len(m), m)
	}
}

func TestDeliverHealthUploadRejectionHandling(t *testing.T) {
	origPath := pendingJobPath
	t.Cleanup(func() { pendingJobPath = origPath })

	for _, tc := range []struct {
		name           string
		status         int
		body           string
		wantPersisted  bool
		wantReportCall bool
		wantErrSubstr  string
	}{
		{
			name:           "HTTP 400 converts to failed AgentReport",
			status:         400,
			body:           `{"error":"invalid payload"}`,
			wantPersisted:  true,
			wantReportCall: true,
			wantErrSubstr:  "体检结果上报被拒绝：HTTP 400 invalid payload",
		},
		{
			name:           "HTTP 404 converts to failed AgentReport",
			status:         404,
			body:           `{"error":"health scan job not found"}`,
			wantPersisted:  true,
			wantReportCall: true,
			wantErrSubstr:  "体检结果上报被拒绝：HTTP 404 health scan job not found",
		},
		{
			name:           "HTTP 409 drops pending job without reporting failed",
			status:         409,
			body:           `{"error":"fencing token mismatch"}`,
			wantPersisted:  false,
			wantReportCall: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pendingJobPath = filepath.Join(t.TempDir(), "pending-job.json")
			job := shared.Job{ID: "job-health-1", Kind: "health.scan", FencingToken: "tok-abc"}
			upload := shared.HealthScanUpload{
				JobID:        job.ID,
				FencingToken: job.FencingToken,
				AgentVersion: Version,
			}
			if err := savePendingHealthUpload(job, upload); err != nil {
				t.Fatalf("savePendingHealthUpload: %v", err)
			}

			var reported *shared.AgentReport
			deliverHealthUpload(
				upload,
				func(shared.HealthScanUpload) error {
					return &serverStatusError{Status: tc.status, Body: tc.body}
				},
				func(r shared.AgentReport) bool {
					cp := r
					reported = &cp
					// Simulate /agent/report temporarily failing so pending-job.json stays persisted for inspection.
					return false
				},
				func() error { return os.Remove(pendingJobPath) },
				savePendingJob,
			)

			if tc.wantReportCall {
				if reported == nil {
					t.Fatalf("expected reportFailed to be invoked")
				}
				if reported.JobID != job.ID || reported.JobKind != "health.scan" || reported.JobStatus != "failed" || reported.FencingToken != job.FencingToken {
					t.Fatalf("unexpected failed report metadata: %+v", *reported)
				}
				if reported.JobError != tc.wantErrSubstr {
					t.Fatalf("JobError=%q, want %q", reported.JobError, tc.wantErrSubstr)
				}
			} else if reported != nil {
				t.Fatalf("did not expect reportFailed to be invoked, got %+v", *reported)
			}

			if tc.wantPersisted {
				pending := loadPendingJob()
				if pending.Health != nil {
					t.Fatalf("expected Health upload cleared from pending-job.json, got %+v", pending.Health)
				}
				if pending.Report.JobID != job.ID || pending.Report.JobKind != "health.scan" || pending.Report.JobStatus != "failed" || pending.Report.FencingToken != job.FencingToken || pending.Report.JobError != tc.wantErrSubstr {
					t.Fatalf("unexpected persisted pending report: %+v", pending.Report)
				}
			} else {
				if _, err := os.Stat(pendingJobPath); !os.IsNotExist(err) {
					t.Fatalf("expected pending-job.json deleted on 409, stat err=%v", err)
				}
			}
		})
	}
}

func TestTrimHealthUploadSetsTruncationFlags(t *testing.T) {
	// Construct a payload exceeding 256 KB driven by large UFW rules, sudoers, and listeners.
	rules := make([]shared.HealthUFWRule, 300)
	for i := range rules {
		rules[i] = shared.HealthUFWRule{
			To:        strings.Repeat("a", 600),
			Action:    "ALLOW",
			Direction: "IN",
			From:      strings.Repeat("b", 600),
		}
	}
	sudo := make([]shared.HealthSudoRule, 100)
	for i := range sudo {
		sudo[i] = shared.HealthSudoRule{
			File: "/etc/sudoers.d/big",
			Line: strings.Repeat("NOPASSWD:", 200),
		}
	}
	listeners := make([]shared.IDSListenPort, 200)
	for i := range listeners {
		listeners[i] = shared.IDSListenPort{
			Proto:   "tcp",
			Address: strings.Repeat("1", 500),
			Port:    10000 + i,
			Process: strings.Repeat("p", 500),
		}
	}
	upload := shared.HealthScanUpload{
		JobID:        "job-trim-flags",
		AgentVersion: Version,
		Facts: shared.HealthFacts{
			Accounts: &shared.HealthAccountFacts{
				SudoersChecked:   true,
				SudoersInstalled: true,
				SudoNoPasswd:     sudo,
			},
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:     true,
				UFWStatus:        "active",
				UFWRules:         rules,
				ListenersChecked: true,
				Listeners:        listeners,
			},
		},
	}
	trimHealthUpload(&upload, shared.MaxHealthReportBytes)
	if !upload.Facts.Exposure.UFWRulesTruncated {
		t.Fatal("expected UFWRulesTruncated=true after trimming UFW rules")
	}
	if !upload.Facts.Accounts.SudoNoPasswdTruncated {
		t.Fatal("expected SudoNoPasswdTruncated=true after trimming sudoers rules")
	}
	if !upload.Facts.Exposure.ListenersTruncated {
		t.Fatal("expected ListenersTruncated=true after trimming listeners")
	}
}

func TestDualStackHealthListenersPreserveFamiliesBothOrders(t *testing.T) {
	ssV4First := strings.Join([]string{
		`LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=101,fd=5))`,
		`LISTEN 0 4096 [::]:5432 [::]:* users:(("postgres",pid=101,fd=6))`,
	}, "\n")
	ssV6First := strings.Join([]string{
		`LISTEN 0 4096 [::]:5432 [::]:* users:(("postgres",pid=101,fd=6))`,
		`LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=101,fd=5))`,
	}, "\n")
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"ss v4 first", ssV4First},
		{"ss v6 first", ssV6First},
	} {
		got := parseHealthNonLoopbackTCPListeners(tc.out)
		if len(got) != 2 {
			t.Fatalf("%s: want 2 entries (v4 + v6), got %d: %+v", tc.name, len(got), got)
		}
		if got[0].Proto != "tcp" || got[0].Address != "0.0.0.0" || got[0].Port != 5432 ||
			got[1].Proto != "tcp6" || got[1].Address != "::" || got[1].Port != 5432 {
			t.Fatalf("%s: unexpected dual-stack listeners: %+v", tc.name, got)
		}
		// IDS parser must remain per-port aggregated (unchanged behavior).
		idsGot := parseNonLoopbackTCPListeners(tc.out)
		if len(idsGot) != 1 || idsGot[0].Port != 5432 {
			t.Fatalf("%s: IDS parser must remain aggregated by port, got %+v", tc.name, idsGot)
		}
	}

	netstatV4First := strings.Join([]string{
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      101/postgres",
		"tcp6       0      0 :::5432                 :::*                    LISTEN      101/postgres",
	}, "\n")
	netstatV6First := strings.Join([]string{
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp6       0      0 :::5432                 :::*                    LISTEN      101/postgres",
		"tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      101/postgres",
	}, "\n")
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"netstat v4 first", netstatV4First},
		{"netstat v6 first", netstatV6First},
	} {
		got := parseNetstatTCPListeners(tc.out)
		if len(got) != 2 {
			t.Fatalf("%s: want 2 entries (v4 + v6), got %d: %+v", tc.name, len(got), got)
		}
		if got[0].Proto != "tcp" || got[0].Address != "0.0.0.0" || got[0].Port != 5432 ||
			got[1].Proto != "tcp6" || got[1].Address != "::" || got[1].Port != 5432 {
			t.Fatalf("%s: unexpected netstat dual-stack listeners: %+v", tc.name, got)
		}
	}
}

func TestSingleFileSudoers101RulesAndByteLimitsSetTruncationFlags(t *testing.T) {
	// 1. Single sudoers file with 101 NOPASSWD rules must set SudoNoPasswdTruncated=true.
	var sb strings.Builder
	for i := 0; i < 101; i++ {
		sb.WriteString("user")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(" ALL=(ALL) NOPASSWD: /usr/bin/id\n")
	}
	env := &fakeHealthEnv{
		exists: map[string]bool{"/etc/sudoers": true},
		files:  map[string]string{"/etc/sudoers": sb.String()},
	}
	acct := &shared.HealthAccountFacts{}
	collectSudoersFacts(env, acct, func(string, error) {})
	if len(acct.SudoNoPasswd) != healthMaxSudoRules || !acct.SudoNoPasswdTruncated {
		t.Fatalf("expected 100 rules and SudoNoPasswdTruncated=true, got len=%d trunc=%v", len(acct.SudoNoPasswd), acct.SudoNoPasswdTruncated)
	}

	// 2. Underlying byte limit (+1 byte past 512 KiB) must mark truncation/errors across files & commands.
	overFile := strings.Repeat("#\n", (healthMaxFileBytes/2)+5)
	overOut := strings.Repeat("a", healthMaxOutputBytes+10)
	env2 := &fakeHealthEnv{
		bins: map[string]string{
			"sshd": "/usr/sbin/sshd",
			"ufw":  "/usr/sbin/ufw",
			"ss":   "/usr/bin/ss",
		},
		exists: map[string]bool{"/etc/sudoers": true},
		files: map[string]string{
			"/etc/passwd":  "root:x:0:0:root:/root:/bin/bash\n" + overFile,
			"/etc/shadow":  "root:!:19000:0:99999:7:::\n" + overFile,
			"/etc/sudoers": overFile,
		},
		runs: map[string]struct {
			out string
			err error
		}{
			"/usr/sbin/sshd -T":            {out: overOut},
			"/usr/sbin/ufw status verbose": {out: "Status: active\nDefault: deny (incoming)\n--\n" + overOut},
			"/usr/bin/ss -H -lntp":         {out: overOut},
		},
	}
	facts := shared.HealthFacts{Errors: map[string]string{}}
	recErr := func(k string, e error) {
		if e != nil {
			facts.Errors[k] = e.Error()
		}
	}
	collectSSHFacts(context.Background(), env2, &facts, recErr)
	collectAccountFacts(env2, &facts, recErr)
	collectExposureFacts(context.Background(), env2, &facts, recErr)

	if facts.Errors["ssh"] == "" {
		t.Fatal("expected ssh error on oversized sshd -T output")
	}
	if !facts.Accounts.PasswdTruncated {
		t.Fatal("expected PasswdTruncated=true when /etc/passwd exceeds healthMaxFileBytes")
	}
	if facts.Errors["shadow"] == "" {
		t.Fatal("expected shadow error when /etc/shadow exceeds healthMaxFileBytes")
	}
	if !facts.Accounts.SudoNoPasswdTruncated {
		t.Fatal("expected SudoNoPasswdTruncated=true when /etc/sudoers exceeds healthMaxFileBytes")
	}
	if !facts.Exposure.UFWRulesTruncated {
		t.Fatal("expected UFWRulesTruncated=true when ufw output exceeds healthMaxOutputBytes")
	}
	if !facts.Exposure.ListenersTruncated {
		t.Fatal("expected ListenersTruncated=true when ss output exceeds healthMaxOutputBytes")
	}
}

func TestUFWStatusVerbosePreservesSourceRuleNumbers(t *testing.T) {
	// sampleUbuntu2404UFW has 6 source rows, with row 2 ("80,443/tcp") expanding into 2 structs.
	_, _, _, _, rules, unparsed := parseUFWStatusVerbose(sampleUbuntu2404UFW)
	if unparsed != 0 {
		t.Fatalf("unexpected unparsed count: %d", unparsed)
	}
	wantNums := []int{1, 2, 2, 3, 4, 5, 6}
	if len(rules) != len(wantNums) {
		t.Fatalf("expected %d rules, got %d", len(wantNums), len(rules))
	}
	for i, want := range wantNums {
		if rules[i].RuleNumber != want {
			t.Fatalf("rule[%d] (%s): RuleNumber=%d, want %d", i, rules[i].To, rules[i].RuleNumber, want)
		}
	}
}

func TestSSHKeyRootFallbackFlagAndLegacyAPTCleanupError(t *testing.T) {
	// 1. Global sshd -T OK, root sshd -T empty -> RootPathsFallback=true, UsedDefaultPaths=false.
	facts := shared.HealthFacts{Errors: map[string]string{"ssh_root": "sshd -C failed"}}
	env := &fakeHealthEnv{
		files: map[string]string{
			"/root/.ssh/authorized_keys": "",
		},
	}
	collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", "", "root:x:0:0:root:/root:/bin/bash\n", true, func(string, error) {})
	if facts.SSH == nil || facts.SSH.Keys == nil {
		t.Fatal("expected SSH.Keys populated")
	}
	if facts.SSH.Keys.UsedDefaultPaths {
		t.Fatal("expected UsedDefaultPaths=false when global sshd -T succeeded")
	}
	if !facts.SSH.Keys.RootPathsFallback {
		t.Fatal("expected RootPathsFallback=true when root sshd -T failed")
	}

	// 2. Legacy APT config cleanup error is surfaced cleanly without leaking credentials.
	legacyPath := filepath.Join("/tmp/fake-state", "apt-clear-hooks.conf")
	env2 := &fakeHealthEnv{
		removeErrs: map[string]error{
			legacyPath: fs.ErrPermission,
		},
	}
	err := prepareIsolatedAPTDirs(env2, "/tmp/fake-state", "/tmp/fake-state/apt-lists", "/tmp/fake-state/apt-cache")
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected sanitized permission denied error from prepareIsolatedAPTDirs, got %v", err)
	}
}

func TestUFWDestinationAddrAndUnparsedRows(t *testing.T) {
	// 1. Destination IPv4 address + port followed by plain port preserves BOTH rules and accurate 1, 2 numbering.
	sampleDest := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
192.0.2.1 5432/tcp         ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere
2001:db8::1 5432/tcp       ALLOW IN    Anywhere (v6)
192.0.2.0/24               ALLOW IN    Anywhere
2001:db8::2 3306/tcp       ALLOW IN    Anywhere
`
	_, _, _, _, rules, unparsed := parseUFWStatusVerbose(sampleDest)
	if unparsed != 0 {
		t.Fatalf("expected 0 unparsed rules, got %d (rules=%+v)", unparsed, rules)
	}
	if len(rules) != 5 {
		t.Fatalf("expected 5 parsed rules, got %d: %+v", len(rules), rules)
	}
	if rules[0].RuleNumber != 1 || rules[0].ToAddr != "192.0.2.1" || rules[0].PortFrom != 5432 || rules[0].PortTo != 5432 || rules[0].V6 {
		t.Fatalf("rule[0] unexpected: %+v", rules[0])
	}
	if rules[1].RuleNumber != 2 || rules[1].ToAddr != "" || rules[1].PortFrom != 80 {
		t.Fatalf("rule[1] unexpected: %+v", rules[1])
	}
	if rules[2].RuleNumber != 3 || rules[2].ToAddr != "2001:db8::1" || rules[2].PortFrom != 5432 || !rules[2].V6 {
		t.Fatalf("rule[2] unexpected: %+v", rules[2])
	}
	if rules[3].RuleNumber != 4 || rules[3].ToAddr != "192.0.2.0/24" || !rules[3].AllPorts || rules[3].V6 {
		t.Fatalf("rule[3] CIDR all-ports unexpected: %+v", rules[3])
	}
	// IPv6 destination without "(v6)" suffix must still be marked V6=true.
	if rules[4].RuleNumber != 5 || rules[4].ToAddr != "2001:db8::2" || rules[4].PortFrom != 3306 || !rules[4].V6 {
		t.Fatalf("rule[4] IPv6 dest without (v6) suffix unexpected: %+v", rules[4])
	}

	// 2. Leading unrecognized inbound action row (invalid port/proto) increments unparsed AND keeps row 2 numbered 2 (not 1!).
	sampleUnparsedAction := `Status: active
Default: deny (incoming)

To                         Action      From
--                         ------      ----
5432/unknownproto          ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere                   (log)
`
	_, _, _, _, rules2, unparsed2 := parseUFWStatusVerbose(sampleUnparsedAction)
	if unparsed2 != 1 {
		t.Fatalf("expected unparsed=1 for unrecognized inbound proto, got %d", unparsed2)
	}
	if len(rules2) != 1 || rules2[0].RuleNumber != 2 || rules2[0].PortFrom != 80 || rules2[0].From != "Anywhere" {
		t.Fatalf("expected second rule to preserve RuleNumber=2 and strip (log), got %+v", rules2)
	}

	// 3. Leading non-action unrecognized line makes rule numbering unreliable -> RuleNumber omitted (0) + unparsed incremented.
	sampleNonAction := `Status: active
Default: deny (incoming)

To                         Action      From
--                         ------      ----
unrecognized malformed rule row without known verb
80/tcp                     ALLOW IN    Anywhere
`
	_, _, _, _, rules3, unparsed3 := parseUFWStatusVerbose(sampleNonAction)
	if unparsed3 != 1 {
		t.Fatalf("expected unparsed=1 for malformed non-action row, got %d", unparsed3)
	}
	if len(rules3) != 1 || rules3[0].RuleNumber != 0 || rules3[0].PortFrom != 80 {
		t.Fatalf("expected unreliable RuleNumber=0 after non-action row, got %+v", rules3)
	}

	// 4. Structured InInterface extraction ("on eth0", "on eth1", "on lo", "on lo0"),
	// combined ToAddr + InInterface, and malformed/duplicate "on" qualifiers counted as unparsed.
	sampleIfaces := `Status: active
Default: deny (incoming)

To                         Action      From
--                         ------      ----
5432/tcp on eth0           DENY IN     Anywhere
5432/tcp on eth1           ALLOW IN    Anywhere
192.0.2.1 5432/tcp on eth2 ALLOW IN    Anywhere
Anywhere on lo             ALLOW IN    Anywhere
5432/tcp on lo0            ALLOW IN    Anywhere
5432/tcp on                ALLOW IN    Anywhere
5432/tcp on eth0 on eth1   ALLOW IN    Anywhere
`
	_, _, _, _, rules4, unparsed4 := parseUFWStatusVerbose(sampleIfaces)
	if unparsed4 != 2 {
		t.Fatalf("expected 2 unparsed malformed interface rows, got %d (rules=%+v)", unparsed4, rules4)
	}
	if len(rules4) != 5 {
		t.Fatalf("expected 5 parsed interface rules, got %d: %+v", len(rules4), rules4)
	}
	if rules4[0].InInterface != "eth0" || rules4[0].Action != "DENY" || rules4[0].RuleNumber != 1 {
		t.Fatalf("rules4[0] unexpected: %+v", rules4[0])
	}
	if rules4[1].InInterface != "eth1" || rules4[1].Action != "ALLOW" || rules4[1].RuleNumber != 2 {
		t.Fatalf("rules4[1] unexpected: %+v", rules4[1])
	}
	if rules4[2].ToAddr != "192.0.2.1" || rules4[2].InInterface != "eth2" || rules4[2].PortFrom != 5432 || rules4[2].RuleNumber != 3 {
		t.Fatalf("rules4[2] unexpected: %+v", rules4[2])
	}
	if rules4[3].InInterface != "lo" || !rules4[3].AllPorts || rules4[3].RuleNumber != 4 {
		t.Fatalf("rules4[3] unexpected: %+v", rules4[3])
	}
	if rules4[4].InInterface != "lo0" || rules4[4].PortFrom != 5432 || rules4[4].RuleNumber != 5 {
		t.Fatalf("rules4[4] unexpected: %+v", rules4[4])
	}

	// 5. IPv4-mapped IPv6 single IP and /128 prefix preserve identical IPv6 address family.
	sampleMapped := `Status: active
Default: deny (incoming)

To                                 Action      From
--                                 ------      ----
::ffff:192.0.2.200 5432/tcp (v6)   ALLOW IN    Anywhere (v6)
::ffff:192.0.2.200/128 5432/tcp    ALLOW IN    Anywhere (v6)
::ffff:127.0.0.1 5432/tcp (v6)     ALLOW IN    Anywhere (v6)
::ffff:127.0.0.1/128 5432/tcp      ALLOW IN    Anywhere (v6)
`
	_, _, _, _, rules5, unparsed5 := parseUFWStatusVerbose(sampleMapped)
	if unparsed5 != 0 || len(rules5) != 4 {
		t.Fatalf("expected 4 mapped rules with 0 unparsed, got unparsed=%d rules=%+v", unparsed5, rules5)
	}
	if rules5[0].ToAddr != "::ffff:192.0.2.200" || !rules5[0].V6 {
		t.Fatalf("single mapped IPv6 must keep mapped ToAddr and V6=true: %+v", rules5[0])
	}
	if rules5[1].ToAddr != "::ffff:192.0.2.200/128" || !rules5[1].V6 {
		t.Fatalf("/128 mapped IPv6 unexpected: %+v", rules5[1])
	}
	if rules5[2].ToAddr != "::ffff:127.0.0.1" || !rules5[2].V6 {
		t.Fatalf("single mapped loopback must keep mapped ToAddr and V6=true: %+v", rules5[2])
	}
	if rules5[3].ToAddr != "::ffff:127.0.0.1/128" || !rules5[3].V6 {
		t.Fatalf("/128 mapped loopback unexpected: %+v", rules5[3])
	}
}



