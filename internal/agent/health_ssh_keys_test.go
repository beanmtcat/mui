package agent

import (
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"mui/internal/shared"
)

func TestParseSSHDAuthorizedKeysFileAndCommand(t *testing.T) {
	// CONSTRUCTED sshd -T sample including multi-path authorizedkeysfile and
	// authorizedkeyscommand alongside standard two-field directives.
	sample := `port 22
permitrootlogin prohibit-password
passwordauthentication no
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2 /etc/ssh/Keys/%u
authorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys
maxauthtries 4
`
	m := parseSSHDTest(sample)
	if m["permitrootlogin"] != "prohibit-password" || m["maxauthtries"] != "4" {
		t.Fatalf("two-field sshd -T parsing broken: %#v", m)
	}
	if _, leaked := m["authorizedkeysfile"]; leaked {
		t.Fatalf("authorizedkeysfile should be parsed separately, not inside two-field map")
	}

	paths, found := parseSSHDAuthorizedKeysFile(sample)
	if !found || len(paths) != 3 {
		t.Fatalf("want 3 authorizedkeysfile paths, got found=%v paths=%v", found, paths)
	}
	if paths[0] != ".ssh/authorized_keys" || paths[1] != ".ssh/authorized_keys2" || paths[2] != "/etc/ssh/Keys/%u" {
		t.Fatalf("unexpected authorizedkeysfile paths (case must be preserved): %v", paths)
	}
	if !parseSSHDAuthorizedKeysCommand(sample) {
		t.Fatalf("expected AuthorizedKeysCommand detected")
	}

	noneSample := "authorizedkeysfile none\nauthorizedkeyscommand none\n"
	nonePaths, noneFound := parseSSHDAuthorizedKeysFile(noneSample)
	if !noneFound || len(nonePaths) != 0 {
		t.Fatalf("expected none authorizedkeysfile -> empty found=true, got found=%v paths=%v", noneFound, nonePaths)
	}
	if parseSSHDAuthorizedKeysCommand(noneSample) {
		t.Fatalf("expected authorizedkeyscommand none -> false")
	}
}

func TestExpandAuthorizedKeysPath(t *testing.T) {
	cases := []struct {
		pattern, user, uid, home, want string
	}{
		{".ssh/authorized_keys", "ops", "1001", "/home/ops", "/home/ops/.ssh/authorized_keys"},
		{"%h/.ssh/authorized_keys2", "root", "0", "/root", "/root/.ssh/authorized_keys2"},
		{"/etc/ssh/authorized_keys/%u", "ops", "1001", "/home/ops", "/etc/ssh/authorized_keys/ops"},
		{"/etc/ssh/uid/%U/keys", "ops", "1001", "/home/ops", "/etc/ssh/uid/1001/keys"},
		{"/etc/ssh/%%h/%u/keys", "ops", "1001", "/home/ops", "/etc/ssh/%h/ops/keys"},
		// Ensure %h containing "%u" is not double-expanded.
		{"%h/.ssh/keys", "ops", "1001", "/home/%u-dir", "/home/%u-dir/.ssh/keys"},
	}
	for _, tc := range cases {
		if got := expandAuthorizedKeysPath(tc.pattern, tc.user, tc.uid, tc.home); got != tc.want {
			t.Fatalf("expand(%q, %q, %q, %q) = %q, want %q", tc.pattern, tc.user, tc.uid, tc.home, got, tc.want)
		}
	}
}

func TestParseAuthorizedKeysOptionsWeakKeysAndSSHKeygenParity(t *testing.T) {
	// Generate real Ed25519, 1024-bit RSA, 2048-bit RSA, and DSA keys in-memory.
	edPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	edSSH, err := ssh.NewPublicKey(edPubRaw)
	if err != nil {
		t.Fatalf("ed25519 ssh pub: %v", err)
	}
	edLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH)))

	rsa1024Priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate rsa 1024: %v", err)
	}
	rsa1024SSH, err := ssh.NewPublicKey(&rsa1024Priv.PublicKey)
	if err != nil {
		t.Fatalf("rsa 1024 ssh pub: %v", err)
	}
	rsa1024Line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsa1024SSH)))

	var dsaParams dsa.Parameters
	if err := dsa.GenerateParameters(&dsaParams, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatalf("generate dsa params: %v", err)
	}
	var dsaPriv dsa.PrivateKey
	dsaPriv.Parameters = dsaParams
	if err := dsa.GenerateKey(&dsaPriv, rand.Reader); err != nil {
		t.Fatalf("generate dsa key: %v", err)
	}
	dsaSSH, err := ssh.NewPublicKey(&dsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("dsa ssh pub: %v", err)
	}
	dsaLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(dsaSSH)))

	longComment := "\x1b[31mlaptop\x07\x00 " + strings.Repeat("c", 90)
	content := strings.Join([]string{
		"# comment line",
		"not a valid public key line with secret_token_should_not_appear",
		`command="/usr/local/bin/backup --arg \"hello world\"",from="10.0.0.0/8,192.168.1.1",no-pty ` + edLine + " " + longComment,
		rsa1024Line + " legacy-rsa-1024",
		dsaLine + " legacy-dsa",
	}, "\n") + "\n"

	parsed := parseAuthorizedKeysContent("root", []byte(content))
	if len(parsed) != 3 {
		t.Fatalf("want 3 valid keys, got %d: %+v", len(parsed), parsed)
	}

	// 1. Ed25519 with quoted-space options and sanitized/truncated comment.
	k0 := parsed[0]
	if k0.Type != "ssh-ed25519" || k0.Fingerprint != ssh.FingerprintSHA256(edSSH) {
		t.Fatalf("unexpected ed25519 key: %+v", k0)
	}
	if len([]rune(k0.Comment)) != 64 || strings.ContainsAny(k0.Comment, "\x1b\x07\x00") {
		t.Fatalf("comment not properly sanitized/truncated: len=%d %q", len([]rune(k0.Comment)), k0.Comment)
	}
	wantOpts := "command=,from=,no-pty"
	if strings.Join(k0.Options, ",") != wantOpts {
		t.Fatalf("options=%v, want %s", k0.Options, wantOpts)
	}
	rawJSON, _ := json.Marshal(parsed)
	if strings.Contains(string(rawJSON), "hello world") || strings.Contains(string(rawJSON), "secret_token_should_not_appear") {
		t.Fatalf("untrusted option values or invalid lines leaked into JSON: %s", string(rawJSON))
	}

	// 2. 1024-bit RSA detected with exact RSABits.
	k1 := parsed[1]
	if k1.Type != "ssh-rsa" || k1.RSABits != 1024 {
		t.Fatalf("expected 1024-bit ssh-rsa, got %+v", k1)
	}

	// 3. ssh-dss detected.
	k2 := parsed[2]
	if k2.Type != "ssh-dss" {
		t.Fatalf("expected ssh-dss, got %+v", k2)
	}

	// 4. Compare fingerprint byte-for-byte with local ssh-keygen -lf if installed.
	if sshKeygen, err := exec.LookPath("ssh-keygen"); err == nil {
		tmp := t.TempDir()
		keyPath := filepath.Join(tmp, "test_ed25519")
		if out, err := exec.Command(sshKeygen, "-t", "ed25519", "-N", "", "-C", "parity-check", "-f", keyPath).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen generate: %v: %s", err, string(out))
		}
		pubBytes, err := os.ReadFile(keyPath + ".pub")
		if err != nil {
			t.Fatalf("read pub: %v", err)
		}
		lfOut, err := exec.Command(sshKeygen, "-lf", keyPath+".pub").CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -lf: %v: %s", err, string(lfOut))
		}
		// ssh-keygen -lf output format: "<bits> SHA256:<hash> <comment> (<TYPE>)"
		lfFields := strings.Fields(string(lfOut))
		if len(lfFields) < 2 || !strings.HasPrefix(lfFields[1], "SHA256:") {
			t.Fatalf("unexpected ssh-keygen -lf output: %q", string(lfOut))
		}
		gotKeys := parseAuthorizedKeysContent("root", pubBytes)
		if len(gotKeys) != 1 || gotKeys[0].Fingerprint != lfFields[1] {
			t.Fatalf("fingerprint mismatch vs ssh-keygen -lf: ours=%+v ssh-keygen=%q", gotKeys, lfFields[1])
		}
	}
}

func TestCollectSSHKeysSymlinkToShadowNeverLeaksContent(t *testing.T) {
	tmp := t.TempDir()
	fakeShadow := filepath.Join(tmp, "fake-shadow")
	shadowBody := "root:$6$UltraSecretSaltXYZ$DoNotLeakPasswordHash9876543210:19999:0:99999:7:::\n" +
		"ops:$y$j9T$AnotherSecretSalt$AnotherHashFragmentABC:19999:0:99999:7:::\n"
	if err := os.WriteFile(fakeShadow, []byte(shadowBody), 0600); err != nil {
		t.Fatalf("write fake shadow: %v", err)
	}

	homeDir := filepath.Join(tmp, "root-home")
	sshDir := filepath.Join(homeDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	authPath := filepath.Join(sshDir, "authorized_keys")
	if err := os.Symlink(fakeShadow, authPath); err != nil {
		t.Fatalf("symlink authorized_keys -> fake-shadow: %v", err)
	}

	// Read via real filesystem (including symlink resolution) into fakeHealthEnv.
	realReadBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read symlinked file: %v", err)
	}
	env := &fakeHealthEnv{
		files: map[string]string{
			authPath: string(realReadBytes),
		},
	}

	passwdRaw := "root:x:0:0:root:" + homeDir + ":/bin/bash\n"
	facts := shared.HealthFacts{Errors: map[string]string{}}
	collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", "", passwdRaw, true, func(k string, err error) {
		facts.Errors[k] = err.Error()
	})

	if facts.SSH == nil || facts.SSH.Keys == nil || !facts.SSH.Keys.Checked {
		t.Fatalf("expected SSH keys checked=true, got %+v", facts.SSH)
	}
	if len(facts.SSH.Keys.Keys) != 0 {
		t.Fatalf("expected 0 parsed keys from fake /etc/shadow, got %+v", facts.SSH.Keys.Keys)
	}

	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	jsonStr := string(raw)
	for _, secret := range []string{"UltraSecretSaltXYZ", "DoNotLeakPasswordHash", "AnotherSecretSalt", "AnotherHashFragment", "$6$", "$y$j9T$", "19999:0:99999"} {
		if strings.Contains(jsonStr, secret) {
			t.Fatalf("sensitive fragment %q leaked into HealthFacts JSON: %s", secret, jsonStr)
		}
	}
}

func makeTestEd25519Line(t *testing.T, comment string) (line, fingerprint string) {
	t.Helper()
	pubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
	return line, ssh.FingerprintSHA256(pub)
}

func TestCollectSSHKeysIncompleteFilesAndTruncation(t *testing.T) {
	t.Run("70KB padded file hides trailing key and records oversized", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "root-home")
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		firstLine, firstFP := makeTestEd25519Line(t, "visible-before-64k")
		hiddenLine, hiddenFP := makeTestEd25519Line(t, "hidden-after-64k")

		// Build >70 KB file: 1 visible key at top + 66 KB comment padding + 1 hidden key at end.
		var buf strings.Builder
		buf.WriteString(firstLine + "\n")
		padLine := "#" + strings.Repeat("A", 126) + "\n" // 128 bytes/line
		for buf.Len() < 66*1024 {
			buf.WriteString(padLine)
		}
		buf.WriteString(hiddenLine + "\n")
		// Pad past 70 KB total.
		for buf.Len() < 70*1024 {
			buf.WriteString(padLine)
		}

		authPath := filepath.Join(sshDir, "authorized_keys")
		if err := os.WriteFile(authPath, []byte(buf.String()), 0600); err != nil {
			t.Fatalf("write oversized authorized_keys: %v", err)
		}

		env := &fakeHealthEnv{useRealFS: true}
		passwdRaw := "root:x:0:0:root:" + home + ":/bin/bash\n"
		facts := shared.HealthFacts{Errors: map[string]string{}}
		collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", "", passwdRaw, true, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})

		kf := facts.SSH.Keys
		if kf.UsedDefaultPaths {
			t.Fatalf("expected UsedDefaultPaths=false when sshd -T had authorizedkeysfile")
		}
		if len(kf.IncompleteFiles) != 1 {
			t.Fatalf("want 1 incomplete file, got %+v", kf.IncompleteFiles)
		}
		inc := kf.IncompleteFiles[0]
		if inc.User != "root" || inc.Path != authPath || inc.Reason != shared.SSHKeyFileIssueOversized || inc.Size < 70*1024 || inc.Error != "" {
			t.Fatalf("unexpected oversized issue: %+v", inc)
		}

		// Visible key within first 64 KB is reported; trailing key past 66 KB is NOT.
		foundVisible := false
		for _, k := range kf.Keys {
			if k.Fingerprint == firstFP {
				foundVisible = true
			}
			if k.Fingerprint == hiddenFP {
				t.Fatalf("trailing key beyond 64 KB should NOT have been parsed")
			}
		}
		if !foundVisible {
			t.Fatalf("expected key inside first 64 KB to still be parsed and reported")
		}
	})

	t.Run("unreadable file records read_error without leaking file content", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "ops-home")
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		authPath := filepath.Join(sshDir, "authorized_keys")
		secretPayload := "SECRET_CONTENT_MUST_NOT_LEAK_998877\n"
		if err := os.WriteFile(authPath, []byte(secretPayload), 0000); err != nil {
			t.Fatalf("write 0000 file: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(authPath, 0600) })

		env := &fakeHealthEnv{useRealFS: true}
		if os.Geteuid() == 0 {
			// Root bypasses mode 0000; simulate EACCES explicitly.
			env.keyReads = map[string]healthKeyFileRead{
				authPath: {ErrorKind: "permission denied"},
			}
		}
		passwdRaw := "ops:x:1000:1000:Ops:" + home + ":/bin/bash\n"
		facts := shared.HealthFacts{Errors: map[string]string{}}
		collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", "", passwdRaw, true, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})

		kf := facts.SSH.Keys
		if len(kf.IncompleteFiles) != 1 {
			t.Fatalf("want 1 read_error entry, got %+v", kf.IncompleteFiles)
		}
		inc := kf.IncompleteFiles[0]
		if inc.User != "ops" || inc.Path != authPath || inc.Reason != shared.SSHKeyFileIssueReadError || inc.Size != 0 || inc.Error == "" {
			t.Fatalf("unexpected read_error issue: %+v", inc)
		}
		raw, _ := json.Marshal(facts)
		if strings.Contains(string(raw), "SECRET_CONTENT_MUST_NOT_LEAK") {
			t.Fatalf("file content leaked into upload: %s", string(raw))
		}
	})

	t.Run("directory, symlink-to-directory, and FIFO record not_regular without blocking", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "u-home")
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		dirAsFile := filepath.Join(sshDir, "authorized_keys")
		if err := os.Mkdir(dirAsFile, 0700); err != nil {
			t.Fatalf("mkdir authorized_keys: %v", err)
		}
		fifoPath := filepath.Join(sshDir, "authorized_keys2")
		if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		symDirTarget := filepath.Join(tmp, "some-dir")
		if err := os.Mkdir(symDirTarget, 0700); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		symPath := filepath.Join(sshDir, "authorized_keys3")
		if err := os.Symlink(symDirTarget, symPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		env := &fakeHealthEnv{useRealFS: true}
		passwdRaw := "alice:x:1001:1001:Alice:" + home + ":/bin/bash\n"
		facts := shared.HealthFacts{Errors: map[string]string{}}

		done := make(chan struct{})
		go func() {
			collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2 .ssh/authorized_keys3\n", "", passwdRaw, true, func(k string, err error) {
				facts.Errors[k] = err.Error()
			})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("collectSSHKeyFacts blocked on FIFO!")
		}

		kf := facts.SSH.Keys
		if len(kf.IncompleteFiles) != 3 {
			t.Fatalf("want 3 not_regular issues (dir, fifo, symlink->dir), got %+v", kf.IncompleteFiles)
		}
		for _, inc := range kf.IncompleteFiles {
			if inc.Reason != shared.SSHKeyFileIssueNotRegular || inc.Size != 0 || inc.Error != "" {
				t.Fatalf("expected not_regular with zero size/error, got %+v", inc)
			}
		}
	})

	t.Run("600 keys reports 500, Truncated=true, TotalKeys=600, and still traverses remaining files", func(t *testing.T) {
		var u1File1, u1File2, u2File1 strings.Builder
		for i := 0; i < 300; i++ {
			line, _ := makeTestEd25519Line(t, fmt.Sprintf("u1-a-%d", i))
			u1File1.WriteString(line + "\n")
		}
		for i := 0; i < 250; i++ {
			line, _ := makeTestEd25519Line(t, fmt.Sprintf("u1-b-%d", i))
			u1File2.WriteString(line + "\n")
		}
		for i := 0; i < 50; i++ {
			line, _ := makeTestEd25519Line(t, fmt.Sprintf("u2-%d", i))
			u2File1.WriteString(line + "\n")
		}

		env := &fakeHealthEnv{
			files: map[string]string{
				"/home/u1/.ssh/authorized_keys":  u1File1.String(),
				"/home/u1/.ssh/authorized_keys2": u1File2.String(),
				"/home/u2/.ssh/authorized_keys":  u2File1.String(),
			},
			keyReads: map[string]healthKeyFileRead{
				// Second file for u2 is oversized: must still be visited after hitting 500 keys!
				"/home/u2/.ssh/authorized_keys2": {
					Data:      []byte("# padded\n"),
					Size:      72000,
					Oversized: true,
				},
			},
		}
		passwdRaw := "u1:x:1001:1001::/home/u1:/bin/bash\nu2:x:1002:1002::/home/u2:/bin/bash\n"
		facts := shared.HealthFacts{Errors: map[string]string{}}
		collectSSHKeyFacts(env, &facts, "", "", passwdRaw, true, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})

		kf := facts.SSH.Keys
		if !kf.UsedDefaultPaths {
			t.Fatalf("expected UsedDefaultPaths=true when sshd -T output empty")
		}
		if len(kf.Keys) != 500 {
			t.Fatalf("want 500 keys reported, got %d", len(kf.Keys))
		}
		if !kf.Truncated || kf.TotalKeys != 600 {
			t.Fatalf("want Truncated=true TotalKeys=600, got Truncated=%v TotalKeys=%d", kf.Truncated, kf.TotalKeys)
		}
		if len(kf.IncompleteFiles) != 1 || kf.IncompleteFiles[0].User != "u2" || kf.IncompleteFiles[0].Reason != shared.SSHKeyFileIssueOversized {
			t.Fatalf("expected u2 oversized file still discovered past 500 keys, got %+v", kf.IncompleteFiles)
		}
	})

	t.Run("missing file (ENOENT) and non-directory parent (ENOTDIR) record nothing", func(t *testing.T) {
		tmp := t.TempDir()
		homeMissing := filepath.Join(tmp, "missing-home")
		if err := os.MkdirAll(homeMissing, 0700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		homeNotDir := filepath.Join(tmp, "notdir-home")
		if err := os.MkdirAll(homeNotDir, 0700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		// Make ~/.ssh a regular file so ~/.ssh/authorized_keys returns ENOTDIR.
		if err := os.WriteFile(filepath.Join(homeNotDir, ".ssh"), []byte("not a dir"), 0600); err != nil {
			t.Fatalf("write .ssh file: %v", err)
		}

		env := &fakeHealthEnv{useRealFS: true}
		passwdRaw := "u1:x:1001:1001::" + homeMissing + ":/bin/bash\nu2:x:1002:1002::" + homeNotDir + ":/bin/bash\n"
		facts := shared.HealthFacts{Errors: map[string]string{}}
		collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", "", passwdRaw, true, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})

		kf := facts.SSH.Keys
		if len(kf.IncompleteFiles) != 0 || len(kf.Keys) != 0 || kf.Truncated {
			t.Fatalf("expected clean empty audit on ENOENT/ENOTDIR, got %+v", kf)
		}
	})

	t.Run("root Match authorizedkeysfile and %U numeric UID token are honored", func(t *testing.T) {
		tmp := t.TempDir()
		rootKeyPath := filepath.Join(tmp, "root-match-keys")
		uidKeyPath := filepath.Join(tmp, "uid-1001-keys")
		rootLine, _ := makeTestEd25519Line(t, "root-match")
		uidLine, _ := makeTestEd25519Line(t, "uid-match")
		if err := os.WriteFile(rootKeyPath, []byte(rootLine+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(uidKeyPath, []byte(uidLine+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		env := &fakeHealthEnv{useRealFS: true}
		passwdRaw := fmt.Sprintf("root:x:0:0:root:%s:/bin/bash\nops:x:1001:1001:ops:%s:/bin/bash\n", filepath.Join(tmp, "root"), filepath.Join(tmp, "ops"))
		globalSSHD := fmt.Sprintf("authorizedkeysfile %s/uid-%%U-keys\nauthorizedkeyscommand none\n", tmp)
		rootSSHD := fmt.Sprintf("authorizedkeysfile %s\nauthorizedkeyscommand /usr/local/bin/root-keys\n", rootKeyPath)
		facts := shared.HealthFacts{Errors: map[string]string{}}
		collectSSHKeyFacts(env, &facts, globalSSHD, rootSSHD, passwdRaw, true, func(k string, err error) {
			facts.Errors[k] = err.Error()
		})
		if !facts.SSH.Keys.HasAuthorizedKeysCommand {
			t.Fatal("expected root Match authorizedkeyscommand to be detected")
		}
		if len(facts.SSH.Keys.Keys) != 2 {
			t.Fatalf("expected 2 keys (root via Match + ops via %%U), got %+v", facts.SSH.Keys.Keys)
		}
		seenUsers := map[string]bool{}
		for _, k := range facts.SSH.Keys.Keys {
			seenUsers[k.User] = true
		}
		if !seenUsers["root"] || !seenUsers["ops"] {
			t.Fatalf("expected keys for both root and ops, got %+v", facts.SSH.Keys.Keys)
		}
	})
}

