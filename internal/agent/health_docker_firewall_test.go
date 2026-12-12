package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mui/internal/shared"
)

func mustReadAgentFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(b)
}

func TestCollectDockerFirewallFacts_Fixtures(t *testing.T) {
	t.Run("debian12_docker_default", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save -t nat":     {out: mustReadAgentFixture(t, "iptables_debian12_docker_default_nat.txt")},
				"/usr/sbin/iptables-save -t filter":  {out: mustReadAgentFixture(t, "iptables_debian12_docker_default_filter.txt")},
				"/usr/sbin/ip6tables-save -t nat":    {out: ""},
				"/usr/sbin/ip6tables-save -t filter": {out: ""},
			},
			files: map[string]string{
				"/proc/412/comm":    "dockerd\n",
				"/proc/412/cmdline": "/usr/bin/dockerd\x00-H\x00fd://\x00--containerd=/run/containerd/containerd.sock\x00",
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if fw == nil || !fw.Checked || !fw.DaemonConfigRead {
			t.Fatalf("expected Checked & DaemonConfigRead (missing daemon.json = defaults), got %+v", fw)
		}
		if fw.IPTables != nil || fw.IP6Tables != nil || fw.UserlandProxy != nil {
			t.Fatalf("expected nil daemon.json pointers when file absent, got %+v", fw)
		}
		if !fw.NATChecked4 || !fw.DockerUserChecked4 || !fw.NATChecked6 || !fw.DockerUserChecked6 {
			t.Fatalf("expected all nat/filter tables checked, got %+v", fw)
		}
		if fw.DNATTruncated || fw.DockerUserTruncated {
			t.Fatalf("unexpected truncation flags: %+v", fw)
		}
		if len(fw.DNAT) != 4 {
			t.Fatalf("expected 4 DNAT rules, got %d: %+v", len(fw.DNAT), fw.DNAT)
		}
		if fw.DNAT[0] != (shared.HealthDockerDNAT{
			V6: false, Proto: "tcp", HostIP: "", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306, InIfaceNegated: "docker0",
		}) {
			t.Fatalf("unexpected DNAT[0]: %+v", fw.DNAT[0])
		}
		if fw.DNAT[1] != (shared.HealthDockerDNAT{
			V6: false, Proto: "tcp", HostIP: "203.0.113.10", HostPort: 5432, ToAddr: "172.18.0.3", ToPort: 5432, InIfaceNegated: "br-a1b2c3d4e5f6",
		}) {
			t.Fatalf("unexpected DNAT[1]: %+v", fw.DNAT[1])
		}
		if fw.DNAT[2].HostIP != "127.0.0.1" || fw.DNAT[2].HostPort != 6379 {
			t.Fatalf("unexpected DNAT[2]: %+v", fw.DNAT[2])
		}
		if fw.DNAT[3].Proto != "udp" || fw.DNAT[3].HostPort != 5353 || fw.DNAT[3].ToPort != 5353 {
			t.Fatalf("unexpected DNAT[3]: %+v", fw.DNAT[3])
		}
		if len(fw.DockerUserRules) != 1 || fw.DockerUserRules[0].Target != "RETURN" || fw.DockerUserRules[0].Raw != "-A DOCKER-USER -j RETURN" {
			t.Fatalf("expected single DOCKER-USER RETURN rule, got %+v", fw.DockerUserRules)
		}
		// Verify strictly read-only *-save commands with 10s timeout.
		for _, call := range env.runCalls {
			base := filepath.Base(call.Name)
			if base != "iptables-save" && base != "ip6tables-save" {
				t.Fatalf("disallowed command executed: %+v", call)
			}
			if call.Timeout != dockerIPTablesTimeout {
				t.Fatalf("expected 10s timeout, got %s", call.Timeout)
			}
		}
	})

	t.Run("debian12_iptables_false", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save -t nat":     {out: mustReadAgentFixture(t, "iptables_debian12_iptables_false_nat.txt")},
				"/usr/sbin/iptables-save -t filter":  {out: mustReadAgentFixture(t, "iptables_debian12_iptables_false_filter.txt")},
				"/usr/sbin/ip6tables-save -t nat":    {out: ""},
				"/usr/sbin/ip6tables-save -t filter": {out: ""},
			},
			files: map[string]string{
				"/etc/docker/daemon.json": `{"iptables": false, "ip6tables": false, "userland-proxy": true, "registry-mirrors": ["https://secret.local"]}`,
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if !fw.DaemonConfigRead || fw.IPTables == nil || *fw.IPTables != false || fw.IP6Tables == nil || *fw.IP6Tables != false || fw.UserlandProxy == nil || *fw.UserlandProxy != true {
			t.Fatalf("unexpected daemon.json parsed values: %+v", fw)
		}
		if !fw.NATChecked4 || len(fw.DNAT) != 0 || len(fw.DockerUserRules) != 0 {
			t.Fatalf("expected 0 DNAT and 0 DOCKER-USER rules when iptables=false, got %+v", fw)
		}
		rawJSON, _ := json.Marshal(fw)
		if strings.Contains(string(rawJSON), "secret.local") {
			t.Fatalf("unrelated daemon.json key leaked into firewall facts: %s", string(rawJSON))
		}
	})

	t.Run("debian12_ufw_docker", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save -t nat":     {out: mustReadAgentFixture(t, "iptables_debian12_ufw_docker_nat.txt")},
				"/usr/sbin/iptables-save -t filter":  {out: mustReadAgentFixture(t, "iptables_debian12_ufw_docker_filter.txt")},
				"/usr/sbin/ip6tables-save -t nat":    {out: ""},
				"/usr/sbin/ip6tables-save -t filter": {out: ""},
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if len(fw.DNAT) != 1 || fw.DNAT[0].HostPort != 3306 {
			t.Fatalf("expected 1 DNAT on 3306, got %+v", fw.DNAT)
		}
		if len(fw.DockerUserRules) != 6 {
			t.Fatalf("expected 6 DOCKER-USER rules, got %d: %+v", len(fw.DockerUserRules), fw.DockerUserRules)
		}
		if fw.DockerUserRules[0].Target != "ufw-user-forward" {
			t.Fatalf("expected ufw-user-forward target, got %+v", fw.DockerUserRules[0])
		}
		if fw.DockerUserRules[3].InIface != "eth0" || fw.DockerUserRules[3].Source != "10.0.0.0/8" || fw.DockerUserRules[3].Target != "RETURN" {
			t.Fatalf("unexpected DOCKER-USER rule[3]: %+v", fw.DockerUserRules[3])
		}
		if fw.DockerUserRules[4].Proto != "tcp" || fw.DockerUserRules[4].DPort != "3306" || fw.DockerUserRules[4].Target != "ufw-docker-logging-deny" {
			t.Fatalf("unexpected DOCKER-USER rule[4]: %+v", fw.DockerUserRules[4])
		}
	})

	t.Run("ubuntu2404_nft_backend_and_quoted_comments", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save -t nat":     {out: mustReadAgentFixture(t, "iptables_ubuntu2404_nft_nat.txt")},
				"/usr/sbin/iptables-save -t filter":  {out: mustReadAgentFixture(t, "iptables_ubuntu2404_nft_filter.txt")},
				"/usr/sbin/ip6tables-save -t nat":    {out: ""},
				"/usr/sbin/ip6tables-save -t filter": {out: ""},
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if len(fw.DNAT) != 1 || fw.DNAT[0].HostPort != 8080 || fw.DNAT[0].ToAddr != "172.17.0.8" || fw.DNAT[0].ToPort != 80 {
			t.Fatalf("expected DNAT 8080->172.17.0.8:80 (ignoring -j DROP inside quoted comment), got %+v", fw.DNAT)
		}
		if len(fw.DockerUserRules) != 2 {
			t.Fatalf("expected 2 DOCKER-USER rules, got %+v", fw.DockerUserRules)
		}
		r0 := fw.DockerUserRules[0]
		if r0.Target != "DROP" || r0.InIface != "ens3" || r0.Source != "!192.168.0.0/16" || r0.Proto != "tcp" || r0.DPort != "3306,5432" {
			t.Fatalf("unexpected nft DOCKER-USER rule[0]: %+v", r0)
		}
	})

	t.Run("debian12_ipv6", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save -t nat":     {out: ""},
				"/usr/sbin/iptables-save -t filter":  {out: ""},
				"/usr/sbin/ip6tables-save -t nat":    {out: mustReadAgentFixture(t, "ip6tables_debian12_nat.txt")},
				"/usr/sbin/ip6tables-save -t filter": {out: mustReadAgentFixture(t, "ip6tables_debian12_filter.txt")},
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if !fw.NATChecked6 || !fw.DockerUserChecked6 {
			t.Fatalf("expected v6 tables checked, got %+v", fw)
		}
		if len(fw.DNAT) != 3 {
			t.Fatalf("expected 3 IPv6 DNAT rules, got %d: %+v", len(fw.DNAT), fw.DNAT)
		}
		if fw.DNAT[0] != (shared.HealthDockerDNAT{
			V6: true, Proto: "tcp", HostIP: "", HostPort: 3306, ToAddr: "fd00::2", ToPort: 3306, InIfaceNegated: "docker0",
		}) {
			t.Fatalf("unexpected v6 DNAT[0]: %+v", fw.DNAT[0])
		}
		if fw.DNAT[1] != (shared.HealthDockerDNAT{
			V6: true, Proto: "tcp", HostIP: "2001:db8::10", HostPort: 5432, ToAddr: "fd00:1::3", ToPort: 5432, InIfaceNegated: "br-v6net",
		}) {
			t.Fatalf("unexpected v6 DNAT[1]: %+v", fw.DNAT[1])
		}
		if fw.DNAT[2].HostIP != "::1" || fw.DNAT[2].HostPort != 6379 {
			t.Fatalf("unexpected v6 DNAT[2]: %+v", fw.DNAT[2])
		}
		if len(fw.DockerUserRules) != 3 || !fw.DockerUserRules[0].V6 || fw.DockerUserRules[0].Source != "2001:db8:cafe::/48" || fw.DockerUserRules[1].Target != "DROP" {
			t.Fatalf("unexpected v6 DOCKER-USER rules: %+v", fw.DockerUserRules)
		}
	})
}

func TestCollectDockerFirewallFacts_CmdlineConfigFileAndErrors(t *testing.T) {
	t.Run("cmdline_overrides_daemon_json_and_strips_other_flags", func(t *testing.T) {
		env := &fakeHealthEnv{
			files: map[string]string{
				"/proc/100/comm": "systemd\n",
				"/proc/500/comm": "dockerd\n",
				"/proc/500/cmdline": strings.Join([]string{
					"/usr/bin/dockerd",
					"--iptables=false",
					"--ip6tables", "false",
					"--userland-proxy=false",
					"--tlskey=/etc/docker/super-secret-key.pem",
					"--authorization-plugin=secret-auth-plugin",
				}, "\x00") + "\x00",
				"/etc/docker/daemon.json": `{"iptables": true, "ip6tables": true, "userland-proxy": true}`,
			},
		}
		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if fw.IPTables == nil || !*fw.IPTables || fw.CmdlineIPTables == nil || *fw.CmdlineIPTables {
			t.Fatalf("expected daemon.json iptables=true and cmdline iptables=false, got %+v", fw)
		}
		if fw.CmdlineIP6Tables == nil || *fw.CmdlineIP6Tables {
			t.Fatalf("expected cmdline ip6tables=false, got %+v", fw)
		}
		if fw.CmdlineUserlandProxy == nil || *fw.CmdlineUserlandProxy {
			t.Fatalf("expected cmdline userland-proxy=false, got %+v", fw)
		}
		raw, _ := json.Marshal(fw)
		if strings.Contains(string(raw), "super-secret-key") || strings.Contains(string(raw), "secret-auth-plugin") {
			t.Fatalf("unrelated dockerd cmdline flags leaked: %s", string(raw))
		}
	})

	t.Run("config_file_flag_reads_custom_path", func(t *testing.T) {
		env := &fakeHealthEnv{
			files: map[string]string{
				"/proc/600/comm":    "dockerd\n",
				"/proc/600/cmdline": "/usr/bin/dockerd\x00--config-file=/etc/docker/custom.json\x00",
				"/etc/docker/daemon.json": `{"iptables": true}`,
				"/etc/docker/custom.json": `{"iptables": false, "userland-proxy": false}`,
			},
		}
		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if !fw.DaemonConfigRead || fw.IPTables == nil || *fw.IPTables != false || fw.UserlandProxy == nil || *fw.UserlandProxy != false {
			t.Fatalf("expected custom config-file values, got %+v", fw)
		}
	})

	t.Run("relative_config_file_rejected", func(t *testing.T) {
		env := &fakeHealthEnv{
			files: map[string]string{
				"/proc/601/comm":          "dockerd\n",
				"/proc/601/cmdline":       "/usr/bin/dockerd\x00--config-file\x00relative/daemon.json\x00",
				"/etc/docker/daemon.json": `{"iptables": false}`,
			},
		}
		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if fw.DaemonConfigRead || fw.IPTables != nil || !strings.Contains(fw.Errors["daemon_json"], "绝对路径") {
			t.Fatalf("expected relative --config-file rejection, got %+v", fw)
		}
	})

	t.Run("invalid_and_oversized_daemon_json", func(t *testing.T) {
		envBad := &fakeHealthEnv{
			files: map[string]string{
				"/etc/docker/daemon.json": `{"iptables": not-json, "secret": "SHOULD_NOT_APPEAR"}`,
			},
		}
		dfBad := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envBad, dfBad)
		if dfBad.Firewall.DaemonConfigRead || !strings.Contains(dfBad.Firewall.Errors["daemon_json"], "JSON 格式无效") {
			t.Fatalf("expected invalid JSON error, got %+v", dfBad.Firewall)
		}
		if strings.Contains(dfBad.Firewall.Errors["daemon_json"], "SHOULD_NOT_APPEAR") {
			t.Fatalf("daemon.json contents leaked into error: %q", dfBad.Firewall.Errors["daemon_json"])
		}

		envBig := &fakeHealthEnv{
			files: map[string]string{
				"/etc/docker/daemon.json": `{"pad":"` + strings.Repeat("x", dockerDaemonJSONMaxBytes) + `"}`,
			},
		}
		dfBig := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envBig, dfBig)
		if dfBig.Firewall.DaemonConfigRead || !strings.Contains(dfBig.Firewall.Errors["daemon_json"], "256 KiB") {
			t.Fatalf("expected oversized daemon.json error, got %+v", dfBig.Firewall)
		}
	})

	t.Run("missing_iptables_save_on_nft_only_host", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
		}
		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if fw.NATChecked4 || fw.DockerUserChecked4 || fw.NATChecked6 || fw.DockerUserChecked6 {
			t.Fatalf("expected checked flags false when iptables-save absent, got %+v", fw)
		}
		if !strings.Contains(fw.Errors["nat4"], "未安装 iptables-save，无法确认") {
			t.Fatalf("expected missing iptables-save message, got %+v", fw.Errors)
		}
	})
}

func TestCollectDockerFirewallFacts_TruncationAndSanitization(t *testing.T) {
	// 1. >512 DNAT rules and >128 DOCKER-USER rules trigger truncation markers.
	var natBuf strings.Builder
	natBuf.WriteString("*nat\n")
	for i := 1; i <= 520; i++ {
		fmt.Fprintf(&natBuf, "-A DOCKER ! -i docker0 -p tcp -m tcp --dport %d -j DNAT --to-destination 172.17.0.2:%d\n", 10000+i, 10000+i)
	}
	natBuf.WriteString("COMMIT\n")

	var filterBuf strings.Builder
	filterBuf.WriteString("*filter\n")
	// Include a rule with ANSI escapes and >300 chars to verify sanitization & 300-rune Raw cap.
	longComment := "\x1b[31m" + strings.Repeat("A", 350) + "\x1b[0m"
	fmt.Fprintf(&filterBuf, "-A DOCKER-USER -i eth0 -m comment --comment \"%s\" -j DROP\n", longComment)
	for i := 1; i <= 135; i++ {
		fmt.Fprintf(&filterBuf, "-A DOCKER-USER -i eth0 -p tcp --dport %d -j DROP\n", 20000+i)
	}
	filterBuf.WriteString("COMMIT\n")

	env := &fakeHealthEnv{
		bins: map[string]string{
			"iptables-save":  "/usr/sbin/iptables-save",
			"ip6tables-save": "/usr/sbin/ip6tables-save",
		},
		runs: map[string]struct {
			out string
			err error
		}{
			"/usr/sbin/iptables-save -t nat":     {out: natBuf.String()},
			"/usr/sbin/iptables-save -t filter":  {out: filterBuf.String()},
			"/usr/sbin/ip6tables-save -t nat":    {out: ""},
			"/usr/sbin/ip6tables-save -t filter": {out: ""},
		},
	}

	df := &shared.HealthDockerFacts{DockerPresent: true}
	collectDockerFirewallFacts(context.Background(), env, df)
	fw := df.Firewall
	if !fw.DNATTruncated || len(fw.DNAT) != dockerMaxDNATRules {
		t.Fatalf("expected DNAT capped at %d with DNATTruncated=true, got len=%d trunc=%v", dockerMaxDNATRules, len(fw.DNAT), fw.DNATTruncated)
	}
	if !fw.DockerUserTruncated || len(fw.DockerUserRules) != dockerMaxUserRules {
		t.Fatalf("expected DOCKER-USER capped at %d with DockerUserTruncated=true, got len=%d trunc=%v", dockerMaxUserRules, len(fw.DockerUserRules), fw.DockerUserTruncated)
	}
	if len([]rune(fw.DockerUserRules[0].Raw)) > dockerUserRawMaxRunes || strings.Contains(fw.DockerUserRules[0].Raw, "\x1b") {
		t.Fatalf("expected Raw sanitized and capped to %d runes, got len=%d raw=%q", dockerUserRawMaxRunes, len([]rune(fw.DockerUserRules[0].Raw)), fw.DockerUserRules[0].Raw)
	}

	// 2. Output exceeding 1 MiB sets truncation flags even when rule count is below cap.
	var hugeNat strings.Builder
	hugeNat.WriteString("*nat\n")
	hugeNat.WriteString("-A DOCKER ! -i docker0 -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.17.0.2:3306\n")
	padLine := "# " + strings.Repeat("Z", 1020) + "\n"
	for hugeNat.Len() <= dockerIPTablesMaxOutputBytes+4096 {
		hugeNat.WriteString(padLine)
	}
	hugeNat.WriteString("-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.17.0.3:5432\n")
	hugeNat.WriteString("COMMIT\n")

	envBigOut := &fakeHealthEnv{
		bins: map[string]string{
			"iptables-save":  "/usr/sbin/iptables-save",
			"ip6tables-save": "/usr/sbin/ip6tables-save",
		},
		runs: map[string]struct {
			out string
			err error
		}{
			"/usr/sbin/iptables-save -t nat":     {out: hugeNat.String()},
			"/usr/sbin/iptables-save -t filter":  {out: ""},
			"/usr/sbin/ip6tables-save -t nat":    {out: ""},
			"/usr/sbin/ip6tables-save -t filter": {out: ""},
		},
	}
	dfBig := &shared.HealthDockerFacts{DockerPresent: true}
	collectDockerFirewallFacts(context.Background(), envBigOut, dfBig)
	if !dfBig.Firewall.DNATTruncated || len(dfBig.Firewall.DNAT) != 1 || dfBig.Firewall.DNAT[0].HostPort != 3306 {
		t.Fatalf("expected >1 MiB nat output to set DNATTruncated=true and only parse rules before cap, got %+v", dfBig.Firewall)
	}
}

func TestCollectDockerFirewallFacts_BackendVariantAndLegacyWarning(t *testing.T) {
	t.Run("legacy_warning_fixture_and_version_variants", func(t *testing.T) {
		env := &fakeHealthEnv{
			bins: map[string]string{
				"iptables-save":  "/usr/sbin/iptables-save",
				"ip6tables-save": "/usr/sbin/ip6tables-save",
			},
			runs: map[string]struct {
				out string
				err error
			}{
				"/usr/sbin/iptables-save --version":  {out: "iptables-save v1.8.9 (nf_tables)\n"},
				"/usr/sbin/iptables-save -t nat":     {out: mustReadAgentFixture(t, "iptables_debian12_nft_legacy_warning_nat.txt")},
				"/usr/sbin/iptables-save -t filter":  {out: ""},
				"/usr/sbin/ip6tables-save --version": {out: "ip6tables-save v1.8.7 (legacy)\n"},
				"/usr/sbin/ip6tables-save -t nat":    {out: ""},
				"/usr/sbin/ip6tables-save -t filter": {out: mustReadAgentFixture(t, "ip6tables_debian12_nft_legacy_warning_filter.txt")},
			},
		}

		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if fw.IPTablesVariant4 != "nf_tables" {
			t.Fatalf("expected IPTablesVariant4=nf_tables, got %q", fw.IPTablesVariant4)
		}
		if fw.IPTablesVariant6 != "legacy" {
			t.Fatalf("expected IPTablesVariant6=legacy, got %q", fw.IPTablesVariant6)
		}
		if !fw.LegacyTablesPresent4 {
			t.Fatalf("expected LegacyTablesPresent4=true from first-line nat warning, got %+v", fw)
		}
		if !fw.LegacyTablesPresent6 {
			t.Fatalf("expected LegacyTablesPresent6=true from trailing filter warning, got %+v", fw)
		}
		// Ensure only *-save commands were run (never iptables-legacy-save or nft) and with 10s timeout.
		for _, call := range env.runCalls {
			base := filepath.Base(call.Name)
			if base != "iptables-save" && base != "ip6tables-save" {
				t.Fatalf("disallowed command executed: %+v", call)
			}
			if call.Timeout != dockerIPTablesTimeout {
				t.Fatalf("expected 10s timeout on %s %v, got %s", base, call.Args, call.Timeout)
			}
		}
	})

	t.Run("daemon_json_firewall_backend_nftables_and_validation", func(t *testing.T) {
		env := &fakeHealthEnv{
			files: map[string]string{
				"/etc/docker/daemon.json": `{"firewall-backend": "NFTables"}`,
			},
		}
		df := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), env, df)
		fw := df.Firewall
		if !fw.DaemonConfigRead || fw.FirewallBackend != "nftables" {
			t.Fatalf("expected FirewallBackend=nftables, got %+v", fw)
		}

		// Non-string firewall-backend: ignored + recorded in Errors["daemon_json"], valid iptables still preserved.
		envBad := &fakeHealthEnv{
			files: map[string]string{
				"/etc/docker/daemon.json": `{"iptables": false, "firewall-backend": 123}`,
			},
		}
		dfBad := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envBad, dfBad)
		fwBad := dfBad.Firewall
		if !fwBad.DaemonConfigRead || fwBad.IPTables == nil || *fwBad.IPTables != false || fwBad.FirewallBackend != "" {
			t.Fatalf("expected non-string firewall-backend ignored while keeping iptables=false, got %+v", fwBad)
		}
		if !strings.Contains(fwBad.Errors["daemon_json"], "firewall-backend") {
			t.Fatalf("expected daemon_json error for non-string firewall-backend, got %+v", fwBad.Errors)
		}

		// Custom backend truncated to 32 chars and lowercased.
		envCustom := &fakeHealthEnv{
			files: map[string]string{
				"/etc/docker/daemon.json": `{"firewall-backend": "` + strings.Repeat("CustomBackend", 5) + `"}`,
			},
		}
		dfCustom := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envCustom, dfCustom)
		if len([]rune(dfCustom.Firewall.FirewallBackend)) != 32 || dfCustom.Firewall.FirewallBackend != strings.ToLower(dfCustom.Firewall.FirewallBackend) {
			t.Fatalf("expected custom firewall-backend lowercased and capped to 32 chars, got %q", dfCustom.Firewall.FirewallBackend)
		}
	})

	t.Run("cmdline_firewall_backend_eq_and_space_forms", func(t *testing.T) {
		envEq := &fakeHealthEnv{
			files: map[string]string{
				"/proc/700/comm":          "dockerd\n",
				"/proc/700/cmdline":       "/usr/bin/dockerd\x00--firewall-backend=NFTABLES\x00",
				"/etc/docker/daemon.json": `{"firewall-backend": "iptables"}`,
			},
		}
		dfEq := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envEq, dfEq)
		if dfEq.Firewall.FirewallBackend != "iptables" || dfEq.Firewall.CmdlineFirewallBackend != "nftables" {
			t.Fatalf("expected daemon=iptables cmdline=nftables, got %+v", dfEq.Firewall)
		}

		envSpace := &fakeHealthEnv{
			files: map[string]string{
				"/proc/701/comm":          "dockerd\n",
				"/proc/701/cmdline":       "/usr/bin/dockerd\x00--firewall-backend\x00iptables\x00",
				"/etc/docker/daemon.json": `{"firewall-backend": "nftables"}`,
			},
		}
		dfSpace := &shared.HealthDockerFacts{DockerPresent: true}
		collectDockerFirewallFacts(context.Background(), envSpace, dfSpace)
		if dfSpace.Firewall.FirewallBackend != "nftables" || dfSpace.Firewall.CmdlineFirewallBackend != "iptables" {
			t.Fatalf("expected daemon=nftables cmdline=iptables (space form), got %+v", dfSpace.Firewall)
		}
	})

	t.Run("parse_iptables_variant_edge_cases", func(t *testing.T) {
		if got := parseIPTablesVariant("iptables-save v1.8.10 (nf_tables)"); got != "nf_tables" {
			t.Fatalf("want nf_tables, got %q", got)
		}
		if got := parseIPTablesVariant("iptables-save v1.8.7 (legacy)"); got != "legacy" {
			t.Fatalf("want legacy, got %q", got)
		}
		if got := parseIPTablesVariant("iptables-save v1.6.2"); got != "" {
			t.Fatalf("want empty for unknown variant, got %q", got)
		}
	})
}
