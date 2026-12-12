package server

import (
	"strings"
	"testing"
	"time"

	"mui/internal/shared"
)

func boolPtrVal(b bool) *bool { return &b }

func TestDockerPublishedPortFirewallEvaluation_AllScenarios(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	srvUFW := shared.Server{ID: "srv-hk6", FirewallMode: "ufw"}

	makeImageCtx := func(server shared.Server, digests ...string) healthEvalContext {
		scans := map[imageScanKey]storedImageScan{}
		for _, d := range digests {
			scans[imageScanKey{Digest: d, Platform: "linux/amd64"}] = storedImageScan{
				Digest:     d,
				Platform:   "linux/amd64",
				Status:     shared.ImageScanStatusDone,
				FinishedAt: now,
				Result: &shared.HealthImageScanResult{
					CriticalFixable: 1,
					Total:           1,
					JavaDBSkipped:   true,
				},
			}
		}
		return healthEvalContext{
			Server:           server,
			Now:              now,
			TrivyConfigured:  true,
			ImageScanEnabled: true,
			VersionData:      buildVersionDataSnapshot(nil, loadBuiltinVersionData()),
			ImageScans:       scans,
		}
	}

	makeMySQLContainer := func(ports ...shared.HealthDockerPort) shared.HealthDockerContainer {
		return shared.HealthDockerContainer{
			ID:          "cid-mysql",
			Name:        "mysql",
			Image:       "mysql:8.0.36",
			RepoDigests: []string{"mysql@" + testDigestA},
			ImageOS:     "linux",
			ImageArch:   "amd64",
			NetworkMode: "bridge",
			Ports:       ports,
		}
	}

	activeDenyUFW := func(rules ...shared.HealthUFWRule) *shared.HealthExposureFacts {
		return &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			UFWRules:           rules,
			ListenersChecked:   true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "docker-proxy", PID: 900},
			},
		}
	}

	// Scenario 1: Old Agent (no Firewall facts) -> legacy judgment preserved + upgrade hint in Actual.
	t.Run("1_old_agent_legacy_with_upgrade_hint", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: nil,
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high, got %s/%s", risky.Status, risky.Severity)
		}
		if !strings.Contains(risky.Actual, dockerFirewallUpgradeHint) {
			t.Fatalf("risky missing upgrade hint: %q", risky.Actual)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium {
			t.Fatalf("bypass want fail/medium, got %s/%s", bypass.Status, bypass.Severity)
		}
		if !strings.Contains(bypass.Actual, dockerFirewallUpgradeHint) {
			t.Fatalf("bypass missing upgrade hint: %q", bypass.Actual)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, dockerFirewallUpgradeHint) || !strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
	})

	// Scenario 2: Default iptables=true + DNAT + DOCKER-USER single unconditional RETURN -> bypass.
	t.Run("2_default_dnat_return_only_bypass", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
					DNAT: []shared.HealthDockerDNAT{
						{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306, InIfaceNegated: "docker0"},
					},
					DockerUserRules: []shared.HealthDockerUserRule{
						{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
					},
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high, got %s/%s (%s)", risky.Status, risky.Severity, risky.Actual)
		}
		if strings.Contains(risky.Actual, dockerFirewallUpgradeHint) {
			t.Fatalf("new Agent should not emit upgrade hint: %q", risky.Actual)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium {
			t.Fatalf("bypass want fail/medium, got %s/%s", bypass.Status, bypass.Severity)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln want fail/high with 绕过 UFW, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// Scenario 3: DNAT + custom DROP rule in DOCKER-USER -> uncertain:
	// docker_bypass=fail/info, risky_service not high (unknown), image.vuln conservatively fail/high without "绕过 UFW".
	t.Run("3_dnat_with_docker_user_drop_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
					DNAT: []shared.HealthDockerDNAT{
						{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
					},
					DockerUserRules: []shared.HealthDockerUserRule{
						{V6: false, Raw: "-A DOCKER-USER -i eth0 -p tcp --dport 3306 -j DROP", Target: "DROP", InIface: "eth0", Proto: "tcp", DPort: "3306"},
						{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
					},
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo {
			t.Fatalf("bypass want fail/info, got %s/%s (%s)", bypass.Status, bypass.Severity, bypass.Summary)
		}
		if !strings.Contains(bypass.Actual, "无法确认") || !strings.Contains(bypass.Actual, "DOCKER-USER 链存在 1 条自定义规则") {
			t.Fatalf("bypass unexpected Actual: %q", bypass.Actual)
		}

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status == shared.HealthStatusFail {
			t.Fatalf("risky must NOT fail high when DOCKER-USER has custom rules, got %s/%s (%s)", risky.Status, risky.Severity, risky.Actual)
		}
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "DOCKER-USER") {
			t.Fatalf("risky want unknown with DOCKER-USER coverage note, got %+v", risky)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want conservative fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if strings.Contains(iv.Actual, "绕过 UFW") || !strings.Contains(iv.Actual, "DOCKER-USER") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
	})

	// Scenario 4: daemon.json "iptables": false, no DNAT, UFW active default deny 3306 ->
	// NOT exposed: risky_service pass, docker_bypass pass (with docker-proxy note), image.vuln fail/medium.
	t.Run("4_iptables_false_ufw_denies_3306", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           boolPtrVal(false),
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusPass {
			t.Fatalf("risky want pass when iptables=false and UFW denies 3306, got %+v", risky)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusPass {
			t.Fatalf("bypass want pass when iptables=false, got %+v", bypass)
		}
		if !strings.Contains(bypass.Actual, "另有 1 个已发布端口经 docker-proxy 受 UFW 约束，未计入") {
			t.Fatalf("bypass missing docker-proxy note: %q", bypass.Actual)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
			t.Fatalf("image.vuln want fail/medium when UFW blocks docker-proxy, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "Docker 未直接写 iptables，UFW 已拒绝该端口的公网访问") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
	})

	// Scenario 5: Same as 4, but UFW allows 3306 -> exposed via docker-proxy:
	// risky_service fail/high with proxy+UFW reason, docker_bypass pass (did not bypass UFW), image.vuln fail/high without "绕过 UFW".
	t.Run("5_iptables_false_ufw_allows_3306", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(shared.HealthUFWRule{
				RuleNumber: 1, To: "3306/tcp", PortFrom: 3306, PortTo: 3306, Protos: []string{"tcp"}, Action: "ALLOW", Direction: "IN", From: "Anywhere",
			}),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           boolPtrVal(false),
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high when UFW allows 3306, got %+v", risky)
		}
		if !strings.Contains(risky.Actual, "经 docker-proxy 受 UFW 约束；本机 UFW 允许任意来源") || strings.Contains(risky.Risk, "绕过 UFW") {
			t.Fatalf("risky unexpected Actual/Risk: actual=%q risk=%q", risky.Actual, risky.Risk)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusPass || !strings.Contains(bypass.Actual, "经 docker-proxy 受 UFW 约束") {
			t.Fatalf("bypass want pass with docker-proxy note (not bypassing UFW), got %+v", bypass)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
		if !strings.Contains(iv.Actual, "经 docker-proxy 受 UFW 约束；本机 UFW 允许任意来源") || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln unexpected Actual: %q", iv.Actual)
		}
	})

	// Scenario 6: "iptables": false & "userland-proxy": false, no host listener -> NOT exposed.
	// Plus cross-check: if a host listener IS actually present on 3306, fall back to 4b UFW check.
	t.Run("6_iptables_false_userland_proxy_false", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: &shared.HealthExposureFacts{
				UFWInstalled:     true,
				UFWStatus:        "inactive", // Even with UFW inactive, no host listener means NOT exposed!
				ListenersChecked: true,
				Listeners:        nil,
			},
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           boolPtrVal(false),
					UserlandProxy:      boolPtrVal(false),
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		if risky := evalNetRiskyService(facts, ctx); risky.Status != shared.HealthStatusPass {
			t.Fatalf("risky want pass when userland-proxy=false and no listener, got %+v", risky)
		}
		if bypass := evalNetDockerBypass(facts, ctx); bypass.Status != shared.HealthStatusPass {
			t.Fatalf("bypass want pass when userland-proxy=false, got %+v", bypass)
		}
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium || !strings.Contains(iv.Actual, "宿主机未监听该端口") {
			t.Fatalf("image.vuln want fail/medium with no-listener note, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}

		// Cross-check: host actually has a non-loopback listener on 3306 -> fall back to 4b (UFW inactive -> exposed!).
		factsWithListener := facts
		expCopy := *facts.Exposure
		expCopy.Listeners = []shared.IDSListenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "docker-proxy"}}
		factsWithListener.Exposure = &expCopy
		if risky := evalNetRiskyService(factsWithListener, ctx); risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("cross-check with live host listener should fall back to 4b and fail high, got %+v", risky)
		}
	})

	// Scenario 7: Config says iptables=true, but live nat table has NO matching DNAT ->
	// fail closed as BackendUncertain (possible legacy/nft backend mismatch or non-iptables backend).
	t.Run("7_config_true_but_no_dnat_backend_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           boolPtrVal(true),
					IPTablesVariant4:   "nf_tables",
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
					DNAT:               nil, // No DNAT rule seen in iptables-save!
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "iptables-save（nf_tables）中未见该端口的 DNAT") {
			t.Fatalf("risky want unknown with BackendUncertain reason, got %+v", risky)
		}
		if risky.Remediation == nil || !strings.Contains(risky.Remediation.Debian, "iptables-legacy-save") || !strings.Contains(risky.Remediation.Debian, "nft list ruleset") {
			t.Fatalf("risky missing BackendUncertain remediation: %+v", risky.Remediation)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo || !strings.Contains(bypass.Actual, "无法确认") {
			t.Fatalf("bypass want fail/info on BackendUncertain, got %+v", bypass)
		}
		if bypass.Remediation == nil || !strings.Contains(bypass.Remediation.Debian, "iptables-legacy-save") || !strings.Contains(bypass.Remediation.Debian, "忽略") {
			t.Fatalf("bypass missing BackendUncertain remediation: %+v", bypass.Remediation)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "无法确认是否绕过 UFW") || strings.Contains(iv.Actual, "会绕过 UFW 规则") {
			t.Fatalf("image.vuln want conservative fail/high without bypass claim, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// Scenario 8: ip6tables=false while v4 has DNAT -> v4 bypasses, v6 follows docker-proxy+UFW separately.
	t.Run("8_ip6tables_false_v4_dnat_separate_families", func(t *testing.T) {
		cV4 := makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})
		cV6 := shared.HealthDockerContainer{
			ID:          "cid-pg-v6",
			Name:        "pg-v6",
			Image:       "postgres:16.4",
			RepoDigests: []string{"postgres@" + testDigestB},
			ImageOS:     "linux",
			ImageArch:   "amd64",
			NetworkMode: "bridge",
			Ports: []shared.HealthDockerPort{
				{HostIP: "::", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"},
			},
		}
		fw := &shared.HealthDockerFirewallFacts{
			Checked:            true,
			DaemonConfigRead:   true,
			IPTables:           boolPtrVal(true),
			IP6Tables:          boolPtrVal(false),
			NATChecked4:        true,
			NATChecked6:        true,
			DockerUserChecked4: true,
			DockerUserChecked6: true,
			DNAT: []shared.HealthDockerDNAT{
				{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
			},
			DockerUserRules: []shared.HealthDockerUserRule{
				{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
			},
		}

		// Part A: Separate v4 container (bypass) and v6 container (UFW denied).
		factsSep := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{cV4, cV6},
				Firewall:      fw,
			},
		}
		ctxSep := makeImageCtx(srvUFW, testDigestA, testDigestB)
		risky := evalNetRiskyService(factsSep, ctxSep)
		if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high for v4 bypass only, got %+v", risky)
		}
		if !strings.Contains(risky.Summary, "1 项") || strings.Contains(risky.Actual, "pg-v6") {
			t.Fatalf("expected only v4 mysql (1 item) exposed, not v6 pg-v6: summary=%q actual=%q", risky.Summary, risky.Actual)
		}
		bypass := evalNetDockerBypass(factsSep, ctxSep)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium || !strings.Contains(bypass.Summary, "1 个非回环发布端口绕过 UFW") || !strings.Contains(bypass.Actual, "另有 1 个已发布端口经 docker-proxy 受 UFW 约束") {
			t.Fatalf("bypass unexpected result: summary=%q actual=%q", bypass.Summary, bypass.Actual)
		}
		// v6-only container alone -> image.vuln must be medium (not exposed!).
		factsV6Only := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cV6}, Firewall: fw},
		}
		ivV6 := evalImageVuln(factsV6Only, makeImageCtx(srvUFW, testDigestB))
		if ivV6.Status != shared.HealthStatusFail || ivV6.Severity != shared.HealthSeverityMedium {
			t.Fatalf("v6-only container with ip6tables=false & UFW deny want fail/medium, got %s/%s actual=%q", ivV6.Status, ivV6.Severity, ivV6.Actual)
		}

		// Part B: Dual-stack binding on same container -> merged item takes more severe (v4 bypass) and explains both families.
		cDual := makeMySQLContainer(
			shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
			shared.HealthDockerPort{HostIP: "::", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
		)
		factsDual := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cDual}, Firewall: fw},
		}
		ctxDual := makeImageCtx(srvUFW, testDigestA)
		riskyDual := evalNetRiskyService(factsDual, ctxDual)
		if riskyDual.Status != shared.HealthStatusFail || !strings.Contains(riskyDual.Summary, "1 项") ||
			!strings.Contains(riskyDual.Actual, "0.0.0.0 / [::]:3306/tcp") ||
			!strings.Contains(riskyDual.Actual, "IPv4：") || !strings.Contains(riskyDual.Actual, "IPv6：") {
			t.Fatalf("dual-stack divergent families unexpected result: summary=%q actual=%q", riskyDual.Summary, riskyDual.Actual)
		}
		ivDual := evalImageVuln(factsDual, ctxDual)
		if ivDual.Status != shared.HealthStatusFail || ivDual.Severity != shared.HealthSeverityHigh {
			t.Fatalf("dual-stack image.vuln want fail/high due to v4 bypass, got %s/%s", ivDual.Status, ivDual.Severity)
		}
	})

	// Scenario 9: nat collection truncated -> uncertain.
	t.Run("9_nat_truncated_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQLContainer(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"}),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					NATChecked4:        true,
					NATChecked6:        true,
					DNATTruncated:      true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo || !strings.Contains(bypass.Actual, "无法确认") {
			t.Fatalf("bypass want fail/info on truncated nat, got %+v", bypass)
		}

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "截断") {
			t.Fatalf("risky want unknown on truncated nat, got %+v", risky)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln want conservative fail/high without 绕过 UFW, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// Scenario 10: 0.0.0.0 and [::] merged: mysql (3306), postgres (5432), redis (6379) each on v4+v6 (6 raw ports)
	// -> Summary counts 3 items, endpoints formatted as "0.0.0.0 / [::]:<port>/tcp".
	t.Run("10_dual_stack_merged_3_services_not_6", func(t *testing.T) {
		cMySQL := makeMySQLContainer(
			shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
			shared.HealthDockerPort{HostIP: "::", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
		)
		cPG := shared.HealthDockerContainer{
			ID: "cid-pg", Name: "postgres", Image: "postgres:16.4",
			RepoDigests: []string{"postgres@" + testDigestA}, ImageOS: "linux", ImageArch: "amd64", NetworkMode: "bridge",
			Ports: []shared.HealthDockerPort{
				{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"},
				{HostIP: "::", HostPort: 5432, ContainerPort: 5432, Proto: "tcp"},
			},
		}
		cRedis := shared.HealthDockerContainer{
			ID: "cid-redis", Name: "redis", Image: "redis:7.2.4",
			RepoDigests: []string{"redis@" + testDigestA}, ImageOS: "linux", ImageArch: "amd64", NetworkMode: "bridge",
			Ports: []shared.HealthDockerPort{
				{HostIP: "0.0.0.0", HostPort: 6379, ContainerPort: 6379, Proto: "tcp"},
				{HostIP: "::", HostPort: 6379, ContainerPort: 6379, Proto: "tcp"},
			},
		}
		facts := shared.HealthFacts{
			Exposure: activeDenyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{cMySQL, cPG, cRedis},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
					DNAT: []shared.HealthDockerDNAT{
						{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
						{V6: true, Proto: "tcp", HostPort: 3306, ToAddr: "fd00::2", ToPort: 3306},
						{V6: false, Proto: "tcp", HostPort: 5432, ToAddr: "172.17.0.3", ToPort: 5432},
						{V6: true, Proto: "tcp", HostPort: 5432, ToAddr: "fd00::3", ToPort: 5432},
						{V6: false, Proto: "tcp", HostPort: 6379, ToAddr: "172.17.0.4", ToPort: 6379},
						{V6: true, Proto: "tcp", HostPort: 6379, ToAddr: "fd00::4", ToPort: 6379},
					},
					DockerUserRules: []shared.HealthDockerUserRule{
						{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
						{V6: true, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
					},
				},
			},
		}
		ctx := makeImageCtx(srvUFW, testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high, got %+v", risky)
		}
		if !strings.Contains(risky.Summary, "共 3 项") {
			t.Fatalf("expected merged Summary count 3, got %q", risky.Summary)
		}
		for _, wantEP := range []string{"0.0.0.0 / [::]:3306/tcp", "0.0.0.0 / [::]:5432/tcp", "0.0.0.0 / [::]:6379/tcp"} {
			if !strings.Contains(risky.Actual, wantEP) {
				t.Fatalf("risky Actual missing merged endpoint %s: %q", wantEP, risky.Actual)
			}
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium {
			t.Fatalf("bypass want fail/medium, got %+v", bypass)
		}
		if !strings.Contains(bypass.Summary, "3 个 Docker 容器有 3 个非回环发布端口绕过 UFW") {
			t.Fatalf("expected merged bypass count 3, got %q", bypass.Summary)
		}
		for _, wantEP := range []string{"0.0.0.0 / [::]:3306/tcp", "0.0.0.0 / [::]:5432/tcp", "0.0.0.0 / [::]:6379/tcp"} {
			if !strings.Contains(bypass.Actual, wantEP) {
				t.Fatalf("bypass Actual missing merged endpoint %s: %q", wantEP, bypass.Actual)
			}
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high, got %s/%s", iv.Status, iv.Severity)
		}
	})
}

func TestDockerPublishedPortBackendUncertainAndLegacyCases(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	srvUFW := shared.Server{ID: "srv-hk6", FirewallMode: "ufw"}

	makeImageCtx := func(digests ...string) healthEvalContext {
		scans := map[imageScanKey]storedImageScan{}
		for _, d := range digests {
			scans[imageScanKey{Digest: d, Platform: "linux/amd64"}] = storedImageScan{
				Digest:     d,
				Platform:   "linux/amd64",
				Status:     shared.ImageScanStatusDone,
				FinishedAt: now,
				Result: &shared.HealthImageScanResult{
					CriticalFixable: 1,
					Total:           1,
					JavaDBSkipped:   true,
				},
			}
		}
		return healthEvalContext{
			Server:           srvUFW,
			Now:              now,
			TrivyConfigured:  true,
			ImageScanEnabled: true,
			VersionData:      buildVersionDataSnapshot(nil, loadBuiltinVersionData()),
			ImageScans:       scans,
		}
	}

	makeMySQL := func(ports ...shared.HealthDockerPort) shared.HealthDockerContainer {
		return shared.HealthDockerContainer{
			ID:          "cid-mysql",
			Name:        "mysql",
			Image:       "mysql:8.0.36",
			RepoDigests: []string{"mysql@" + testDigestA},
			ImageOS:     "linux",
			ImageArch:   "amd64",
			NetworkMode: "bridge",
			Ports:       ports,
		}
	}

	denyUFW := func() *shared.HealthExposureFacts {
		return &shared.HealthExposureFacts{
			UFWInstalled:       true,
			UFWStatus:          "active",
			UFWDefaultIncoming: "deny",
			ListenersChecked:   true,
			Listeners: []shared.IDSListenPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 3306, Process: "docker-proxy"},
				{Proto: "tcp6", Address: "::", Port: 3306, Process: "docker-proxy"},
			},
		}
	}

	// 1. Default iptables (nil -> true), nat checked, no DNAT, UFW denies 3306 (also covers 0.6.39 Agent with empty variant):
	//    -> BackendUncertain: risky=unknown (with reason + remediation), docker_bypass=fail/info, image.vuln=fail/high.
	t.Run("1_default_iptables_no_dnat_becomes_backend_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{makeMySQL(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           nil, // default true, and empty variant like 0.6.39 Agent
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "未知后端") || !strings.Contains(risky.Actual, "未见该端口的 DNAT") {
			t.Fatalf("risky want unknown with 未知后端 reason, got %+v", risky)
		}
		if risky.Remediation == nil || !strings.Contains(risky.Remediation.Debian, "iptables-legacy-save") {
			t.Fatalf("risky missing remediation: %+v", risky.Remediation)
		}

		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo || !strings.Contains(bypass.Actual, "未知后端") {
			t.Fatalf("bypass want fail/info with 未知后端 reason, got %+v", bypass)
		}
		if bypass.Remediation == nil || !strings.Contains(bypass.Remediation.Debian, "nft list ruleset") {
			t.Fatalf("bypass missing remediation: %+v", bypass.Remediation)
		}

		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh {
			t.Fatalf("image.vuln want fail/high (conservative exposed), got %s/%s", iv.Status, iv.Severity)
		}
	})

	// 2. mmcat-hk-6 regression: "iptables": false, no DNAT, UFW active default deny -> NOT exposed.
	t.Run("2_iptables_false_mmcat_hk6_regression_remains_safe", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers: []shared.HealthDockerContainer{
					makeMySQL(
						shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
						shared.HealthDockerPort{HostIP: "::", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
					),
				},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:              true,
					DaemonConfigRead:     true,
					IPTables:             boolPtrVal(false),
					IPTablesVariant4:     "nf_tables",
					IPTablesVariant6:     "nf_tables",
					LegacyTablesPresent4: true, // Even if unrelated legacy tables exist, iptables=false still uses 4b!
					NATChecked4:          true,
					NATChecked6:          true,
					DockerUserChecked4:   true,
					DockerUserChecked6:   true,
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		if risky := evalNetRiskyService(facts, ctx); risky.Status != shared.HealthStatusPass {
			t.Fatalf("mmcat-hk-6 regression: risky want pass, got %+v", risky)
		}
		if bypass := evalNetDockerBypass(facts, ctx); bypass.Status != shared.HealthStatusPass || !strings.Contains(bypass.Actual, "经 docker-proxy 受 UFW 约束") {
			t.Fatalf("mmcat-hk-6 regression: bypass want pass with docker-proxy note, got %+v", bypass)
		}
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
			t.Fatalf("mmcat-hk-6 regression: image.vuln want fail/medium, got %s/%s", iv.Status, iv.Severity)
		}
	})

	// 3. "iptables": false AND "firewall-backend": "nftables" -> backend irrelevant when iptables=false, follows 4b -> NOT exposed.
	t.Run("3_iptables_false_with_nftables_backend_still_safe", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{makeMySQL(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					IPTables:           boolPtrVal(false),
					FirewallBackend:    "nftables",
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		if risky := evalNetRiskyService(facts, ctx); risky.Status != shared.HealthStatusPass {
			t.Fatalf("risky want pass, got %+v", risky)
		}
		if bypass := evalNetDockerBypass(facts, ctx); bypass.Status != shared.HealthStatusPass {
			t.Fatalf("bypass want pass, got %+v", bypass)
		}
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityMedium {
			t.Fatalf("image.vuln want fail/medium, got %s/%s", iv.Status, iv.Severity)
		}
	})

	// 4. "firewall-backend": "nftables" with default iptables -> BackendUncertain.
	t.Run("4_firewall_backend_nftables_default_iptables_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{makeMySQL(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:            true,
					DaemonConfigRead:   true,
					FirewallBackend:    "nftables",
					NATChecked4:        true,
					NATChecked6:        true,
					DockerUserChecked4: true,
					DockerUserChecked6: true,
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "Docker 使用 nftables 防火墙后端") {
			t.Fatalf("risky want unknown with nftables reason, got %+v", risky)
		}
		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo || !strings.Contains(bypass.Actual, "nftables 防火墙后端") {
			t.Fatalf("bypass want fail/info with nftables reason, got %+v", bypass)
		}
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "nftables 防火墙后端") {
			t.Fatalf("image.vuln want fail/high with nftables reason, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// 5. cmdline --firewall-backend=iptables overrides daemon.json nftables -> normal DNAT evaluation (3a bypass).
	t.Run("5_cmdline_iptables_overrides_daemon_nftables", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{makeMySQL(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:                true,
					DaemonConfigRead:       true,
					FirewallBackend:        "nftables",
					CmdlineFirewallBackend: "iptables",
					NATChecked4:            true,
					NATChecked6:            true,
					DockerUserChecked4:     true,
					DockerUserChecked6:     true,
					DNAT: []shared.HealthDockerDNAT{
						{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
					},
					DockerUserRules: []shared.HealthDockerUserRule{
						{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
					},
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		if risky := evalNetRiskyService(facts, ctx); risky.Status != shared.HealthStatusFail || risky.Severity != shared.HealthSeverityHigh {
			t.Fatalf("risky want fail/high, got %+v", risky)
		}
		if bypass := evalNetDockerBypass(facts, ctx); bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityMedium {
			t.Fatalf("bypass want fail/medium, got %+v", bypass)
		}
		if iv := evalImageVuln(facts, ctx); iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "绕过 UFW") {
			t.Fatalf("image.vuln want fail/high with 绕过 UFW, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// 6. LegacyTablesPresent4=true even WITH matching v4 DNAT -> BackendUncertain, NOT 3a bypass
	//    (DOCKER-USER rules may live in the other backend).
	t.Run("6_legacy_tables_present_4_overrides_dnat_to_backend_uncertain", func(t *testing.T) {
		facts := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker: &shared.HealthDockerFacts{
				DockerPresent: true,
				Containers:    []shared.HealthDockerContainer{makeMySQL(shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})},
				Firewall: &shared.HealthDockerFirewallFacts{
					Checked:              true,
					DaemonConfigRead:     true,
					IPTablesVariant4:     "nf_tables",
					LegacyTablesPresent4: true,
					NATChecked4:          true,
					NATChecked6:          true,
					DockerUserChecked4:   true,
					DockerUserChecked6:   true,
					DNAT: []shared.HealthDockerDNAT{
						{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
					},
					DockerUserRules: []shared.HealthDockerUserRule{
						{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
					},
				},
			},
		}
		ctx := makeImageCtx(testDigestA)

		risky := evalNetRiskyService(facts, ctx)
		if risky.Status != shared.HealthStatusUnknown || !strings.Contains(risky.Actual, "同时存在 legacy 表") {
			t.Fatalf("risky want unknown (not 3a high fail) when LegacyTablesPresent4=true, got %+v", risky)
		}
		bypass := evalNetDockerBypass(facts, ctx)
		if bypass.Status != shared.HealthStatusFail || bypass.Severity != shared.HealthSeverityInfo || !strings.Contains(bypass.Actual, "同时存在 legacy 表") {
			t.Fatalf("bypass want fail/info when LegacyTablesPresent4=true, got %+v", bypass)
		}
		iv := evalImageVuln(facts, ctx)
		if iv.Status != shared.HealthStatusFail || iv.Severity != shared.HealthSeverityHigh || !strings.Contains(iv.Actual, "同时存在 legacy 表") || strings.Contains(iv.Actual, "会绕过 UFW 规则") {
			t.Fatalf("image.vuln want conservative fail/high without bypass claim, got %s/%s actual=%q", iv.Status, iv.Severity, iv.Actual)
		}
	})

	// 7. Only LegacyTablesPresent6=true: v4 follows normal DNAT logic, v6 is BackendUncertain;
	//    merged dual-stack item explains both IPv4 and IPv6 separately.
	t.Run("7_only_legacy_tables_present_6_separate_and_merged", func(t *testing.T) {
		fw := &shared.HealthDockerFirewallFacts{
			Checked:              true,
			DaemonConfigRead:     true,
			IPTablesVariant4:     "nf_tables",
			IPTablesVariant6:     "nf_tables",
			LegacyTablesPresent4: false,
			LegacyTablesPresent6: true,
			NATChecked4:          true,
			NATChecked6:          true,
			DockerUserChecked4:   true,
			DockerUserChecked6:   true,
			DNAT: []shared.HealthDockerDNAT{
				{V6: false, Proto: "tcp", HostPort: 3306, ToAddr: "172.17.0.2", ToPort: 3306},
			},
			DockerUserRules: []shared.HealthDockerUserRule{
				{V6: false, Raw: "-A DOCKER-USER -j RETURN", Target: "RETURN"},
			},
		}

		// Part A: Dual-stack merged container -> v4 bypasses (more severe), Reason explains both IPv4 and IPv6.
		cDual := makeMySQL(
			shared.HealthDockerPort{HostIP: "0.0.0.0", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
			shared.HealthDockerPort{HostIP: "::", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"},
		)
		factsDual := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cDual}, Firewall: fw},
		}
		ctxDual := makeImageCtx(testDigestA)

		riskyDual := evalNetRiskyService(factsDual, ctxDual)
		if riskyDual.Status != shared.HealthStatusFail || riskyDual.Severity != shared.HealthSeverityHigh ||
			!strings.Contains(riskyDual.Summary, "共 1 项") ||
			!strings.Contains(riskyDual.Actual, "IPv4：") || !strings.Contains(riskyDual.Actual, "IPv6：iptables-save 提示同时存在 legacy 表") {
			t.Fatalf("dual-stack merged risky unexpected: summary=%q actual=%q", riskyDual.Summary, riskyDual.Actual)
		}
		bypassDual := evalNetDockerBypass(factsDual, ctxDual)
		if bypassDual.Status != shared.HealthStatusFail || bypassDual.Severity != shared.HealthSeverityMedium ||
			!strings.Contains(bypassDual.Actual, "IPv4：") || !strings.Contains(bypassDual.Actual, "IPv6：iptables-save 提示同时存在 legacy 表") {
			t.Fatalf("dual-stack merged bypass unexpected: summary=%q actual=%q", bypassDual.Summary, bypassDual.Actual)
		}
		ivDual := evalImageVuln(factsDual, ctxDual)
		if ivDual.Status != shared.HealthStatusFail || ivDual.Severity != shared.HealthSeverityHigh {
			t.Fatalf("dual-stack image.vuln want fail/high, got %s/%s", ivDual.Status, ivDual.Severity)
		}

		// Part B: v6-only container alone -> BackendUncertain across all 3 checks.
		cV6Only := makeMySQL(shared.HealthDockerPort{HostIP: "::", HostPort: 3306, ContainerPort: 3306, Proto: "tcp"})
		factsV6 := shared.HealthFacts{
			Exposure: denyUFW(),
			Docker:   &shared.HealthDockerFacts{DockerPresent: true, Containers: []shared.HealthDockerContainer{cV6Only}, Firewall: fw},
		}
		if riskyV6 := evalNetRiskyService(factsV6, ctxDual); riskyV6.Status != shared.HealthStatusUnknown || !strings.Contains(riskyV6.Actual, "同时存在 legacy 表") {
			t.Fatalf("v6-only risky want unknown, got %+v", riskyV6)
		}
		if bypassV6 := evalNetDockerBypass(factsV6, ctxDual); bypassV6.Status != shared.HealthStatusFail || bypassV6.Severity != shared.HealthSeverityInfo {
			t.Fatalf("v6-only bypass want fail/info, got %+v", bypassV6)
		}
		if ivV6 := evalImageVuln(factsV6, ctxDual); ivV6.Status != shared.HealthStatusFail || ivV6.Severity != shared.HealthSeverityHigh {
			t.Fatalf("v6-only image.vuln want fail/high, got %s/%s", ivV6.Status, ivV6.Severity)
		}
	})
}

func TestSanitizeIncomingHealthFacts_DockerFirewall(t *testing.T) {
	dnats := make([]shared.HealthDockerDNAT, 600)
	for i := range dnats {
		dnats[i] = shared.HealthDockerDNAT{
			Proto:          "TCP\x1b[31m",
			HostIP:         "192.0.2.1\n",
			HostPort:       3306,
			ToAddr:         "172.17.0.2",
			ToPort:         99999,
			InIfaceNegated: "docker0\t",
		}
	}
	userRules := make([]shared.HealthDockerUserRule, 150)
	for i := range userRules {
		userRules[i] = shared.HealthDockerUserRule{
			Raw:    "\x1b[31m" + strings.Repeat("X", 400) + "\x1b[0m",
			Target: "DROP\n",
		}
	}
	f := shared.HealthFacts{
		Docker: &shared.HealthDockerFacts{
			DockerPresent: true,
			Firewall: &shared.HealthDockerFirewallFacts{
				Checked:                true,
				FirewallBackend:        "NFTABLES\x1b[31m" + strings.Repeat("Z", 40),
				CmdlineFirewallBackend: "IPTABLES\n",
				IPTablesVariant4:       "nf_tables",
				IPTablesVariant6:       "bogus-variant",
				DNAT:                   dnats,
				DockerUserRules:        userRules,
			},
		},
	}
	sanitizeIncomingHealthFacts(&f)
	fw := f.Docker.Firewall
	if len([]rune(fw.FirewallBackend)) != 32 || fw.FirewallBackend != strings.ToLower(fw.FirewallBackend) || strings.Contains(fw.FirewallBackend, "\x1b") {
		t.Fatalf("unexpected sanitized FirewallBackend: %q", fw.FirewallBackend)
	}
	if fw.CmdlineFirewallBackend != "iptables" || fw.IPTablesVariant4 != "nf_tables" || fw.IPTablesVariant6 != "" {
		t.Fatalf("unexpected sanitized backend/variants: %+v", fw)
	}
	if !fw.DNATTruncated || len(fw.DNAT) != 512 {
		t.Fatalf("expected DNAT truncated to 512, got len=%d trunc=%v", len(fw.DNAT), fw.DNATTruncated)
	}
	if fw.DNAT[0].Proto != "tcp" || fw.DNAT[0].HostIP != "192.0.2.1" || fw.DNAT[0].ToPort != 0 {
		t.Fatalf("unexpected sanitized DNAT[0]: %+v", fw.DNAT[0])
	}
	if !fw.DockerUserTruncated || len(fw.DockerUserRules) != 128 {
		t.Fatalf("expected DockerUserRules truncated to 128, got len=%d trunc=%v", len(fw.DockerUserRules), fw.DockerUserTruncated)
	}
	if len([]rune(fw.DockerUserRules[0].Raw)) != 300 || strings.Contains(fw.DockerUserRules[0].Raw, "\x1b") || fw.DockerUserRules[0].Target != "DROP" {
		t.Fatalf("unexpected sanitized DockerUserRules[0]: %+v", fw.DockerUserRules[0])
	}
}
