package server

import (
	"cmp"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	imageScanNotDeployedSummary = "面板未部署 mui-trivy，镜像漏洞扫描未启用"
	imageScanDisabledSummary    = "已在设置中关闭"
	imageScanNotQueuedReason    = "尚未加入扫描队列，下次体检时扫描"
	maxImageVulnRows            = 64
)

type evaluatedContainerImage struct {
	Container shared.HealthDockerContainer
	Target    resolvedContainerImageTarget
	View      shared.HealthImageContainerScan
	Pending   bool
}

func collectImageScanKeysForFacts(facts shared.HealthFacts) []imageScanKey {
	if facts.Docker == nil || !facts.Docker.DockerPresent || len(facts.Docker.Containers) == 0 {
		return nil
	}
	keys := make([]imageScanKey, 0, len(facts.Docker.Containers))
	seen := make(map[imageScanKey]bool, len(facts.Docker.Containers))
	for _, c := range facts.Docker.Containers {
		t := resolveContainerImageTarget(c, facts, shared.Server{})
		if !t.Supported {
			continue
		}
		k := imageScanKey{Digest: t.Digest, Platform: t.Platform}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys
}

func resolveServerImageContainerScans(facts shared.HealthFacts, ctx healthEvalContext) ([]evaluatedContainerImage, int) {
	if facts.Docker == nil || !facts.Docker.DockerPresent || len(facts.Docker.Containers) == 0 {
		return nil, 0
	}
	now := evalNow(ctx)
	items := make([]evaluatedContainerImage, 0, len(facts.Docker.Containers))
	pendingKeys := make(map[imageScanKey]bool)

	for _, c := range facts.Docker.Containers {
		t := resolveContainerImageTarget(c, facts, ctx.Server)
		view := shared.HealthImageContainerScan{
			ContainerName: t.ContainerName,
			Image:         t.Image,
			ImageRef:      t.ImageRef,
			Digest:        t.Digest,
			Platform:      t.Platform,
			Exposed:       t.Exposed,
		}
		if !t.Supported {
			view.Status = shared.ImageScanStatusUnsupported
			view.Error = t.Reason
			items = append(items, evaluatedContainerImage{
				Container: c,
				Target:    t,
				View:      view,
			})
			continue
		}

		key := imageScanKey{Digest: t.Digest, Platform: t.Platform}
		row, exists := ctx.ImageScans[key]
		pending := false
		if !exists {
			if ctx.MissingScanIsPending {
				view.Status = shared.ImageScanStatusQueued
				pending = true
			} else {
				view.Status = shared.ImageScanStatusNotQueued
				view.Error = imageScanNotQueuedReason
			}
		} else {
			switch row.Status {
			case shared.ImageScanStatusQueued, shared.ImageScanStatusRunning:
				if row.PrevResult != nil && !row.PrevFinishedAt.IsZero() && now.Sub(row.PrevFinishedAt) < imageScanPrevResultMaxAge {
					view.Status = shared.ImageScanStatusDone
					view.Rescanning = true
					ft := row.PrevFinishedAt
					view.FinishedAt = &ft
					pft := row.PrevFinishedAt
					view.PreviousFinishedAt = &pft
					view.TrivyVersion = row.PrevTrivyVersion
					if !row.PrevDBUpdatedAt.IsZero() {
						dt := row.PrevDBUpdatedAt
						view.DBUpdatedAt = &dt
					}
					cp := *row.PrevResult
					view.Result = &cp
				} else {
					view.Status = row.Status
					pending = true
				}
			case shared.ImageScanStatusDone:
				if ctx.ImageScanPendingOnExpired && (row.FinishedAt.IsZero() || now.Sub(row.FinishedAt) >= imageScanCacheTTL) {
					if row.Result != nil && !row.FinishedAt.IsZero() && now.Sub(row.FinishedAt) < imageScanPrevResultMaxAge {
						view.Status = shared.ImageScanStatusDone
						view.Rescanning = true
						ft := row.FinishedAt
						view.FinishedAt = &ft
						pft := row.FinishedAt
						view.PreviousFinishedAt = &pft
						view.TrivyVersion = row.TrivyVersion
						if !row.DBUpdatedAt.IsZero() {
							dt := row.DBUpdatedAt
							view.DBUpdatedAt = &dt
						}
						cp := *row.Result
						view.Result = &cp
					} else {
						view.Status = shared.ImageScanStatusQueued
						pending = true
					}
				} else {
					view.Status = shared.ImageScanStatusDone
					view.TrivyVersion = row.TrivyVersion
					if !row.FinishedAt.IsZero() {
						ft := row.FinishedAt
						view.FinishedAt = &ft
					}
					if !row.DBUpdatedAt.IsZero() {
						dt := row.DBUpdatedAt
						view.DBUpdatedAt = &dt
					}
					if row.Result != nil {
						cp := *row.Result
						view.Result = &cp
					} else {
						view.Result = &shared.HealthImageScanResult{JavaDBSkipped: true}
					}
				}
			case shared.ImageScanStatusFailed:
				if ctx.ImageScanPendingOnExpired && (row.FinishedAt.IsZero() || now.Sub(row.FinishedAt) >= imageScanFailedBackoffForError(row.Error)) {
					view.Status = shared.ImageScanStatusQueued
					pending = true
				} else {
					view.Status = shared.ImageScanStatusFailed
					view.Error = row.Error
					view.TrivyVersion = row.TrivyVersion
					if !row.FinishedAt.IsZero() {
						ft := row.FinishedAt
						view.FinishedAt = &ft
					}
					if !row.DBUpdatedAt.IsZero() {
						dt := row.DBUpdatedAt
						view.DBUpdatedAt = &dt
					}
				}
			case shared.ImageScanStatusUnsupported:
				view.Status = shared.ImageScanStatusUnsupported
				view.Error = row.Error
			default:
				if ctx.MissingScanIsPending {
					view.Status = shared.ImageScanStatusQueued
					pending = true
				} else {
					view.Status = shared.ImageScanStatusNotQueued
					view.Error = imageScanNotQueuedReason
				}
			}
		}
		if pending {
			pendingKeys[key] = true
		}
		items = append(items, evaluatedContainerImage{
			Container: c,
			Target:    t,
			View:      view,
			Pending:   pending,
		})
	}
	return items, len(pendingKeys)
}

func imageScanCommonPrecheck(facts shared.HealthFacts, ctx healthEvalContext, res *shared.HealthCheckResult) bool {
	if facts.Docker == nil && facts.Apps == nil {
		res.Status = shared.HealthStatusNA
		res.Summary = agentUpgradeRequiredSummary()
		return false
	}
	if !ctx.TrivyConfigured {
		res.Status = shared.HealthStatusNA
		res.Summary = imageScanNotDeployedSummary
		return false
	}
	if !ctx.ImageScanEnabled {
		res.Status = shared.HealthStatusNA
		res.Summary = imageScanDisabledSummary
		return false
	}
	if !dockerBasePrecheck(facts, res) {
		return false
	}
	if len(facts.Docker.Containers) == 0 {
		if incomplete := dockerIncompleteAuditReason(facts.Docker, false); incomplete != "" {
			res.Status = shared.HealthStatusUnknown
			res.Summary = "部分容器未能读取镜像信息"
			res.Actual = incomplete
			return false
		}
		res.Status = shared.HealthStatusNA
		res.Summary = "当前没有运行中的容器"
		return false
	}
	return true
}

func lookupUpstreamCycleLatest(c shared.HealthDockerContainer, snap *versionDataSnapshot) (productLabel, latest string) {
	if snap == nil {
		return "", ""
	}
	prod, disp, ver, _ := identifyContainerVersionProduct(c)
	if prod == "" || ver == "" {
		return "", ""
	}
	rp, ok := snap.getProduct(prod)
	if !ok || len(rp.Data.Cycles) == 0 {
		return "", ""
	}
	cyc, matched := matchVersionCycle(rp.Data.Cycles, ver)
	if !matched || strings.TrimSpace(cyc.Latest) == "" {
		return "", ""
	}
	return disp, cyc.Latest
}

func buildImageVulnRemediation(vulnItems []evaluatedContainerImage, snap *versionDataSnapshot) *shared.HealthRemediation {
	lines := make([]string, 0, len(vulnItems))
	seenLine := make(map[string]bool, len(vulnItems))
	for _, it := range vulnItems {
		var line string
		if _, latest := lookupUpstreamCycleLatest(it.Container, snap); latest != "" {
			line = fmt.Sprintf("# %s（%s）：上游最新小版本为 %s，升级镜像后请重新体检确认漏洞是否已修复",
				it.View.ContainerName, it.View.Image, latest)
		} else {
			line = fmt.Sprintf("# %s（%s）：拉取该镜像的最新版本（docker compose pull && docker compose up -d），然后重新体检确认",
				it.View.ContainerName, it.View.Image)
		}
		if !seenLine[line] {
			seenLine[line] = true
			lines = append(lines, line)
		}
		if len(lines) >= 5 {
			break
		}
	}
	if len(lines) == 0 {
		lines = append(lines, "拉取该镜像的最新版本（docker compose pull && docker compose up -d），然后重新体检确认")
	}
	cmd := strings.Join(lines, "\n")
	return &shared.HealthRemediation{
		Debian: cmd,
		Alpine: cmd,
	}
}

func formatContainerVulnSummaryLine(it evaluatedContainerImage) string {
	r := it.View.Result
	if r == nil {
		return ""
	}
	expTag := containerExposureInlineTag(it.Target.Exposure)
	rescanTag := ""
	if it.View.Rescanning {
		if it.View.PreviousFinishedAt != nil && !it.View.PreviousFinishedAt.IsZero() {
			rescanTag = fmt.Sprintf("（正在重新扫描，显示 %s 的结果）", it.View.PreviousFinishedAt.UTC().Format("2006-01-02 15:04 UTC"))
		} else {
			rescanTag = "（正在重新扫描）"
		}
	}
	return fmt.Sprintf("%s（%s%s）：有修复版本 严重 %d / 高危 %d，无修复版本 严重 %d / 高危 %d，中危 %d / 低危 %d%s",
		it.View.ContainerName, it.View.Image, expTag,
		r.CriticalFixable, r.HighFixable,
		r.CriticalUnfixed, r.HighUnfixed,
		r.Medium, r.Low,
		rescanTag,
	)
}

func mapImageVulnExposure(it evaluatedContainerImage) string {
	if !it.View.Exposed {
		return shared.ImageVulnExposureNone
	}
	switch it.Target.Exposure.Kind {
	case containerExposurePublishedPort:
		return shared.ImageVulnExposurePublished
	case containerExposurePublishedPortProxy:
		return shared.ImageVulnExposureProxy
	case containerExposurePublishedPortUncertain:
		return shared.ImageVulnExposureUncertain
	case containerExposureHostNetworkListener, containerExposureHostNetworkIncomplete:
		return shared.ImageVulnExposureHost
	default:
		return shared.ImageVulnExposureNone
	}
}

func imageVulnExposureRank(exp string) int {
	switch exp {
	case shared.ImageVulnExposurePublished:
		return 0
	case shared.ImageVulnExposureProxy:
		return 1
	case shared.ImageVulnExposureUncertain:
		return 2
	case shared.ImageVulnExposureHost:
		return 3
	default:
		return 4
	}
}

func populateImageVulnTableFields(res *shared.HealthCheckResult, vulnItems []evaluatedContainerImage, doneCount int, pendingNames []string) {
	if len(vulnItems) > 0 {
		rows := make([]shared.HealthImageVulnRow, 0, len(vulnItems))
		for _, it := range vulnItems {
			r := it.View.Result
			if r == nil {
				continue
			}
			rows = append(rows, shared.HealthImageVulnRow{
				Container:         shared.SanitizeHealthField(it.View.ContainerName, 128),
				Image:             shared.SanitizeHealthField(it.View.Image, 256),
				Exposure:          mapImageVulnExposure(it),
				ExposureNote:      shared.SanitizeHealthField(it.Target.Exposure.Note, 300),
				CriticalFixable:   r.CriticalFixable,
				HighFixable:       r.HighFixable,
				CriticalUnfixable: r.CriticalUnfixed,
				HighUnfixable:     r.HighUnfixed,
				Medium:            r.Medium,
				Low:               r.Low,
			})
		}
		slices.SortFunc(rows, func(a, b shared.HealthImageVulnRow) int {
			if c := cmp.Compare(imageVulnExposureRank(a.Exposure), imageVulnExposureRank(b.Exposure)); c != 0 {
				return c
			}
			if c := cmp.Compare(b.CriticalFixable, a.CriticalFixable); c != 0 {
				return c
			}
			if c := cmp.Compare(b.HighFixable, a.HighFixable); c != 0 {
				return c
			}
			if c := strings.Compare(a.Container, b.Container); c != 0 {
				return c
			}
			return strings.Compare(a.Image, b.Image)
		})
		total := len(rows)
		if len(rows) > maxImageVulnRows {
			rows = rows[:maxImageVulnRows]
		}
		if total > 0 {
			res.ImageVulnRows = rows
			res.ImageVulnRowsTotal = total
		}
	}
	if cleanCount := doneCount - len(vulnItems); cleanCount > 0 {
		res.ImageVulnCleanCount = cleanCount
	}
	if len(pendingNames) > 0 {
		pending := make([]string, 0, len(pendingNames))
		for _, name := range pendingNames {
			if s := shared.SanitizeHealthField(name, 128); s != "" {
				pending = append(pending, s)
			}
		}
		if len(pending) > 0 {
			res.ImageVulnPending = pending
		}
	}
}

func imageUnsupportedKindRank(kind string) int {
	switch kind {
	case imageUnsupportedRetagged:
		return 0
	case imageUnsupportedRegistryNotAllowed:
		return 1
	case imageUnsupportedPlatform:
		return 2
	case imageUnsupportedInvalidRef:
		return 3
	case imageUnsupportedNoRepoDigest:
		return 4
	case imageUnsupportedUnknownSource:
		return 5
	case imageUnsupportedLocalBuild:
		return 7
	default:
		return 6
	}
}

func populateImageUnsupportedFields(res *shared.HealthCheckResult, unsupportedItems []evaluatedContainerImage) {
	if len(unsupportedItems) == 0 {
		return
	}
	rows := make([]shared.HealthImageUnsupportedRow, 0, len(unsupportedItems))
	for _, it := range unsupportedItems {
		reason := strings.TrimSpace(it.View.Error)
		if reason == "" {
			reason = "不支持扫描"
		}
		rows = append(rows, shared.HealthImageUnsupportedRow{
			Container: shared.SanitizeHealthField(it.View.ContainerName, 128),
			Image:     shared.SanitizeHealthField(it.View.Image, 256),
			Kind:      it.Target.ReasonKind,
			Reason:    shared.SanitizeHealthField(reason, 256),
		})
	}
	slices.SortFunc(rows, func(a, b shared.HealthImageUnsupportedRow) int {
		if c := cmp.Compare(imageUnsupportedKindRank(a.Kind), imageUnsupportedKindRank(b.Kind)); c != 0 {
			return c
		}
		if c := strings.Compare(a.Container, b.Container); c != 0 {
			return c
		}
		return strings.Compare(a.Image, b.Image)
	})
	total := len(rows)
	if len(rows) > maxImageVulnRows {
		rows = rows[:maxImageVulnRows]
		res.ImageUnsupportedTotal = total
	}
	res.ImageUnsupportedRows = rows
}

// evalImageVuln evaluates container image vulnerabilities across all running
// containers on a server (Section 5 of Phase E).
func evalImageVuln(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "image.vuln",
		Category: shared.HealthCategoryApp,
		Title:    "容器镜像漏洞",
		Severity: shared.HealthSeverityMedium,
	}
	if !imageScanCommonPrecheck(facts, ctx, &res) {
		return res
	}

	items, pendingCount := resolveServerImageContainerScans(facts, ctx)
	var vulnItems []evaluatedContainerImage
	var unsupportedItems []evaluatedContainerImage
	var doneLines []string
	var pendingNames []string
	var notQueuedNames []string
	doneCount := 0
	failedCount := 0
	anyCritPublic := false
	anyCritPrivate := false
	anyHighFixable := false
	anyCritPublishedPort := false
	var critHostNotes []string

	for _, it := range items {
		if it.Pending {
			pendingNames = append(pendingNames, it.View.ContainerName)
			continue
		}
		if it.View.Status == shared.ImageScanStatusUnsupported {
			unsupportedItems = append(unsupportedItems, it)
			continue
		}
		if it.View.Status == shared.ImageScanStatusNotQueued {
			notQueuedNames = append(notQueuedNames, it.View.ContainerName)
			continue
		}
		if it.View.Status == shared.ImageScanStatusFailed {
			failedCount++
			continue
		}
		if it.View.Status != shared.ImageScanStatusDone || it.View.Result == nil {
			continue
		}
		doneCount++
		r := it.View.Result
		doneLines = append(doneLines, formatContainerVulnSummaryLine(it))
		if r.CriticalFixable > 0 {
			if it.View.Exposed {
				anyCritPublic = true
				if it.Target.Exposure.Kind == containerExposurePublishedPort {
					anyCritPublishedPort = true
				}
				if it.Target.Exposure.Note != "" {
					critHostNotes = append(critHostNotes, it.Target.Exposure.Note)
				}
			} else {
				anyCritPrivate = true
				if it.Target.Exposure.Note != "" {
					critHostNotes = append(critHostNotes, it.Target.Exposure.Note)
				}
			}
			vulnItems = append(vulnItems, it)
		} else if r.HighFixable > 0 {
			anyHighFixable = true
			vulnItems = append(vulnItems, it)
		}
	}

	// 1. Any completed container already has fixable critical/high -> fail immediately
	//    (even if other containers are still scanning).
	if anyCritPublic || anyCritPrivate || anyHighFixable {
		res.Status = shared.HealthStatusFail
		if anyCritPublic {
			res.Severity = shared.HealthSeverityHigh
			res.Summary = fmt.Sprintf("发现 %d 个容器镜像存在有修复版本的严重/高危漏洞（含对外暴露容器）", len(vulnItems))
		} else {
			res.Severity = shared.HealthSeverityMedium
			res.Summary = fmt.Sprintf("发现 %d 个容器镜像存在有修复版本的严重/高危漏洞", len(vulnItems))
		}
		if pendingCount > 0 {
			res.Summary += fmt.Sprintf("（另有 %d 个镜像扫描中）", pendingCount)
		}
		actualParts := make([]string, 0, len(doneLines)+1)
		actualParts = append(actualParts, doneLines...)
		if len(pendingNames) > 0 {
			actualParts = append(actualParts, fmt.Sprintf("扫描中：%s", strings.Join(pendingNames, "、")))
		}
		res.Actual = appendExposureNotes(strings.Join(actualParts, "；"), anyCritPublishedPort, critHostNotes)
		populateImageVulnTableFields(&res, vulnItems, doneCount, pendingNames)
		populateImageUnsupportedFields(&res, unsupportedItems)
		res.Risk = "容器镜像内的系统包或应用依赖存在已知且已有修复版本的严重或高危漏洞，及时重建升级镜像可消除此类已知风险。"
		res.Remediation = buildImageVulnRemediation(vulnItems, effectiveVersionSnapshot(ctx))
		return res
	}

	// 2. No completed issues yet, but scans are still running -> unknown (excluded
	//    from the 1/3 unknown "检查不完整" rule via ImageScanPending=true).
	if pendingCount > 0 {
		res.Status = shared.HealthStatusUnknown
		res.ImageScanPending = true
		res.Summary = fmt.Sprintf("镜像漏洞扫描中（%d 个镜像）", pendingCount)
		var parts []string
		if len(doneLines) > 0 {
			parts = append(parts, doneLines...)
		}
		if len(pendingNames) > 0 {
			parts = append(parts, fmt.Sprintf("扫描中：%s", strings.Join(pendingNames, "、")))
		}
		res.Actual = strings.Join(parts, "；")
		populateImageVulnTableFields(&res, vulnItems, doneCount, pendingNames)
		populateImageUnsupportedFields(&res, unsupportedItems)
		return res
	}

	// 3. Unqueued images remain (e.g. enqueue failed or Trivy was configured
	//    after this report was saved): return unknown and DO count toward the
	//    1/3 incomplete rule (ImageScanPending=false).
	if len(notQueuedNames) > 0 {
		res.Status = shared.HealthStatusUnknown
		res.Summary = "部分镜像尚未扫描"
		var parts []string
		if len(doneLines) > 0 {
			parts = append(parts, doneLines...)
		}
		parts = append(parts, fmt.Sprintf("尚未加入扫描队列（%s）：%s", imageScanNotQueuedReason, strings.Join(notQueuedNames, "、")))
		res.Actual = strings.Join(parts, "；")
		populateImageUnsupportedFields(&res, unsupportedItems)
		return res
	}

	// 4. Nothing scanned successfully (all unsupported, or some/all failed).
	if doneCount == 0 {
		if failedCount == 0 && len(unsupportedItems) > 0 {
			res.Status = shared.HealthStatusNA
			res.Summary = fmt.Sprintf("没有可远程扫描的容器镜像（%d 个镜像不支持远程扫描）", len(unsupportedItems))
			populateImageUnsupportedFields(&res, unsupportedItems)
			return res
		}
		res.Status = shared.HealthStatusUnknown
		res.Summary = "运行中的容器均未能完成镜像漏洞扫描"
		res.Actual = "请查看「容器镜像扫描失败」检查项了解具体原因"
		populateImageUnsupportedFields(&res, unsupportedItems)
		return res
	}

	// 5. All scanned containers have zero fixable critical/high vulnerabilities -> pass.
	res.Status = shared.HealthStatusPass
	res.Summary = fmt.Sprintf("已扫描 %d 个容器镜像，未发现有修复版本的严重或高危漏洞", doneCount)
	if len(doneLines) > 0 {
		res.Actual = strings.Join(doneLines, "；")
	}
	populateImageUnsupportedFields(&res, unsupportedItems)
	return res
}

// evalImageScanFailed reports containers whose remote image scan actually failed
// at info severity. Unsupported images are reported separately as scan coverage
// on image.vuln and do not trigger image.scan_failed.
func evalImageScanFailed(facts shared.HealthFacts, ctx healthEvalContext) shared.HealthCheckResult {
	res := shared.HealthCheckResult{
		ID:       "image.scan_failed",
		Category: shared.HealthCategoryApp,
		Title:    "容器镜像扫描失败",
		Severity: shared.HealthSeverityInfo,
	}
	if !imageScanCommonPrecheck(facts, ctx, &res) {
		return res
	}

	items, pendingCount := resolveServerImageContainerScans(facts, ctx)
	type failedScanItem struct {
		container string
		image     string
		reason    string
	}
	var failedLines []string
	var failedItems []failedScanItem
	doneCount := 0
	unsupportedCount := 0
	for _, it := range items {
		switch it.View.Status {
		case shared.ImageScanStatusFailed:
			reason := strings.TrimSpace(it.View.Error)
			if reason == "" {
				reason = "扫描失败"
			}
			failedLines = append(failedLines, fmt.Sprintf("%s（%s）：%s", it.View.ContainerName, it.View.Image, reason))
			failedItems = append(failedItems, failedScanItem{
				container: it.View.ContainerName,
				image:     it.View.Image,
				reason:    reason,
			})
		case shared.ImageScanStatusUnsupported:
			unsupportedCount++
		case shared.ImageScanStatusDone:
			doneCount++
		}
	}

	if len(failedItems) > 0 {
		res.Status = shared.HealthStatusFail
		res.Severity = shared.HealthSeverityInfo
		res.Summary = fmt.Sprintf("%d 个容器镜像扫描失败", len(failedItems))
		res.Actual = strings.Join(failedLines, "；")
		slices.SortFunc(failedItems, func(a, b failedScanItem) int {
			if c := strings.Compare(a.container, b.container); c != 0 {
				return c
			}
			return strings.Compare(a.image, b.image)
		})
		tbl := newHealthTable(
			shared.HealthTableColumn{Label: "容器", Kind: shared.HealthTableColText},
			shared.HealthTableColumn{Label: "镜像", Kind: shared.HealthTableColMono},
			shared.HealthTableColumn{Label: "原因", Kind: shared.HealthTableColText},
		)
		for _, it := range failedItems {
			tbl.Add(
				shared.HealthTableCell{Text: it.container},
				shared.HealthTableCell{Text: it.image, Title: it.image},
				shared.HealthTableCell{Text: it.reason},
			)
		}
		res.Table = tbl
		return res
	}
	if pendingCount > 0 {
		res.Status = shared.HealthStatusPass
		res.Summary = fmt.Sprintf("暂未发现扫描失败的镜像（%d 个镜像扫描中）", pendingCount)
		return res
	}
	res.Status = shared.HealthStatusPass
	if doneCount == 0 && unsupportedCount > 0 {
		res.Summary = fmt.Sprintf("没有可远程扫描的容器镜像（%d 个镜像不支持远程扫描）", unsupportedCount)
	} else if unsupportedCount > 0 {
		res.Summary = fmt.Sprintf("全部 %d 个可扫描镜像均已完成漏洞扫描（另有 %d 个镜像不支持远程扫描）", doneCount, unsupportedCount)
	} else {
		res.Summary = fmt.Sprintf("全部 %d 个容器镜像均已完成漏洞扫描", doneCount)
	}
	return res
}

// enqueueServerContainerImageScans enqueues scan jobs (and records unsupported
// entries) for a server's running containers AFTER releasing lockServer.
func (a *App) enqueueServerContainerImageScans(containers []shared.HealthDockerContainer, now time.Time) {
	if !a.trivyConfigured() || len(containers) == 0 {
		return
	}
	cfg, err := a.Store.loadHealthSettings()
	if err != nil {
		log.Printf("image scan load settings: %v", err)
		return
	}
	if !cfg.ImageScanEnabled {
		return
	}
	anyEnqueued := false
	seenSupported := make(map[imageScanKey]bool)
	seenUnsupported := make(map[imageScanKey]bool)
	for _, c := range containers {
		t := resolveContainerImageTarget(c, shared.HealthFacts{}, shared.Server{})
		if !t.Supported {
			dk, pk := unsupportedScanStorageKey(t)
			uk := imageScanKey{Digest: dk, Platform: pk}
			if !seenUnsupported[uk] {
				seenUnsupported[uk] = true
				if err := a.Store.RecordUnsupportedImageScan(dk, pk, t.Image, t.Reason, now); err != nil {
					log.Printf("image scan record unsupported %s: %v", t.Image, err)
				}
			}
			continue
		}
		k := imageScanKey{Digest: t.Digest, Platform: t.Platform}
		if seenSupported[k] {
			continue
		}
		seenSupported[k] = true
		enq, err := a.Store.EnqueueImageScan(t.Digest, t.Platform, t.ImageRef, now)
		if err != nil {
			log.Printf("image scan enqueue %s (%s): %v", t.Digest, t.Platform, err)
			continue
		}
		if enq {
			anyEnqueued = true
		}
	}
	if anyEnqueued {
		a.signalImageScanWorker()
	}
}

// reconcileImageScanWriteback updates stored image.vuln and image.scan_failed
// results for every server whose current-EnrollGeneration latest report
// references (digest, platform).
func (a *App) reconcileImageScanWriteback(digest, platform string) {
	if digest == "" || platform == "" {
		return
	}
	reports, err := a.Store.LoadAllHealthReports()
	if err != nil {
		log.Printf("image scan writeback load reports: %v", err)
		return
	}
	servers, err := a.Store.Servers()
	if err != nil {
		log.Printf("image scan writeback load servers: %v", err)
		return
	}
	serverByID := make(map[string]shared.Server, len(servers))
	for _, srv := range servers {
		serverByID[srv.ID] = srv
	}

	var matchedServerIDs []string
	for srvID, rep := range reports {
		srv, ok := serverByID[srvID]
		if !ok || isHealthReportStaleAfterReenroll(srv, rep.EnrollGeneration) {
			continue
		}
		if rep.Facts.Docker == nil || !rep.Facts.Docker.DockerPresent {
			continue
		}
		for _, c := range rep.Facts.Docker.Containers {
			t := resolveContainerImageTarget(c, rep.Facts, srv)
			if t.Supported && t.Digest == digest && t.Platform == platform {
				matchedServerIDs = append(matchedServerIDs, srvID)
				break
			}
		}
	}

	for _, srvID := range matchedServerIDs {
		a.writebackServerImageChecks(srvID, digest, platform)
	}
}

func (a *App) writebackServerImageChecks(serverID, digest, platform string) {
	unlock := a.lockServer(serverID)
	defer unlock()

	server, err := a.Store.Server(serverID)
	if err != nil {
		return
	}
	rep, err := a.Store.LoadHealthReport(serverID)
	if err != nil || rep == nil {
		return
	}
	if isHealthReportStaleAfterReenroll(server, rep.EnrollGeneration) {
		return
	}
	if rep.Facts.Docker == nil || !rep.Facts.Docker.DockerPresent {
		return
	}
	stillMatches := false
	for _, c := range rep.Facts.Docker.Containers {
		t := resolveContainerImageTarget(c, rep.Facts, server)
		if t.Supported && t.Digest == digest && t.Platform == platform {
			stillMatches = true
			break
		}
	}
	if !stillMatches {
		return
	}

	healthCfg, err := a.Store.loadHealthSettings()
	if err != nil {
		healthCfg = defaultHealthSettings()
	}
	imageScans, err := a.Store.LoadImageScansByKeys(collectImageScanKeysForFacts(rep.Facts))
	if err != nil {
		log.Printf("image scan writeback load scans %s: %v", serverID, err)
		return
	}
	prevResults, err := a.Store.LoadHealthResults(serverID)
	if err != nil {
		log.Printf("image scan writeback load prev results %s: %v", serverID, err)
		return
	}
	prevByID := make(map[string]shared.HealthCheckResult, len(prevResults))
	for _, r := range prevResults {
		prevByID[r.ID] = r
	}

	now := a.healthClockNow()
	evalCtx := healthEvalContext{
		Server:           server,
		AgentVersion:     rep.AgentVersion,
		Now:              now,
		VersionData:      a.loadVersionDataSnapshot(),
		TrivyConfigured:  a.trivyConfigured(),
		ImageScanEnabled: healthCfg.ImageScanEnabled,
		ImageScans:       imageScans,
	}
	updated := []shared.HealthCheckResult{
		evalImageVuln(rep.Facts, evalCtx),
		evalImageScanFailed(rep.Facts, evalCtx),
	}
	for i := range updated {
		if updated[i].Status == shared.HealthStatusFail {
			if prev, ok := prevByID[updated[i].ID]; ok && prev.Status == shared.HealthStatusFail && prev.FirstFailedAt != nil && !prev.FirstFailedAt.IsZero() {
				ft := *prev.FirstFailedAt
				updated[i].FirstFailedAt = &ft
			} else {
				ft := now
				updated[i].FirstFailedAt = &ft
			}
		} else {
			updated[i].FirstFailedAt = nil
		}
	}
	if err := a.Store.UpdateHealthCheckResultsTx(serverID, updated); err != nil {
		log.Printf("image scan writeback save %s: %v", serverID, err)
	}
}
