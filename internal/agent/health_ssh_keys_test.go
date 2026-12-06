package agent

import (
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
		pattern, user, home, want string
	}{
		{".ssh/authorized_keys", "ops", "/home/ops", "/home/ops/.ssh/authorized_keys"},
		{"%h/.ssh/authorized_keys2", "root", "/root", "/root/.ssh/authorized_keys2"},
		{"/etc/ssh/authorized_keys/%u", "ops", "/home/ops", "/etc/ssh/authorized_keys/ops"},
		{"/etc/ssh/%%h/%u/keys", "ops", "/home/ops", "/etc/ssh/%h/ops/keys"},
		// Ensure %h containing "%u" is not double-expanded.
		{"%h/.ssh/keys", "ops", "/home/%u-dir", "/home/%u-dir/.ssh/keys"},
	}
	for _, tc := range cases {
		if got := expandAuthorizedKeysPath(tc.pattern, tc.user, tc.home); got != tc.want {
			t.Fatalf("expand(%q, %q, %q) = %q, want %q", tc.pattern, tc.user, tc.home, got, tc.want)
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
	collectSSHKeyFacts(env, &facts, "authorizedkeysfile .ssh/authorized_keys\n", passwdRaw, true, func(k string, err error) {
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
