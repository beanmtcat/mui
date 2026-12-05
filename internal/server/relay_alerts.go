package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"mui/internal/shared"
)

const (
	relayAlertDebounce     = 90 * time.Second
	relayAlertWindow       = 10 * time.Minute
	relayFlappingThreshold = 4
)

type relayAutoChange struct{ to, state, reason string }

type relayAlertWindowState struct {
	fromID, fromName string
	toID, toName     string

	pending       bool
	pendingSince  time.Time
	pendingState  string
	pendingReason string

	alerted          bool
	recoveryNotified bool
	windowStart      time.Time
	transitions      int
	currentState     string
	lastReason       string
}

func relayStateLabel(state string) string {
	switch state {
	case shared.RelayNormal:
		return "正常"
	case shared.RelayDegraded:
		return "降级"
	case shared.RelayProbation:
		return "试跑"
	default:
		return "故障"
	}
}

func relayManualMessage(world routeWorld, line relayLine, override shared.RelayOverride, clear, expired bool) string {
	scope := "服务器「" + world.servers[line.to].Name + "」作为下一跳"
	if line.from != "" {
		scope = "线路「" + world.servers[line.from].Name + " → " + world.servers[line.to].Name + "」"
	}
	if clear && expired {
		return scope + "的手动覆盖已到期。原到期时间 " + formatAlertTime(*override.Until)
	}
	if clear {
		return scope + "已清除手动覆盖"
	}
	until := "永久"
	if override.Until != nil {
		until = formatAlertTime(*override.Until)
	}
	return scope + "已手动设为" + relayStateLabel(override.State) + "，到期时间 " + until
}

func (a *App) clearServerRelayAlerts(serverID string) {
	a.relayAlertsMu.Lock()
	defer a.relayAlertsMu.Unlock()
	for line := range a.relayAlerts {
		if line.from == serverID || line.to == serverID {
			delete(a.relayAlerts, line)
		}
	}
}

func (a *App) expireRelayWindowLocked(line relayLine, window relayAlertWindowState, now time.Time) (relayAlertWindowState, bool, *relayAlertWindowState, bool) {
	if !window.alerted || window.windowStart.IsZero() || now.Before(window.windowStart.Add(relayAlertWindow)) {
		return window, true, nil, false
	}
	var summary *relayAlertWindowState
	if window.transitions >= relayFlappingThreshold {
		snap := window
		summary = &snap
	}
	if window.currentState == shared.RelayNormal {
		delete(a.relayAlerts, line)
		return relayAlertWindowState{}, false, summary, false
	}
	refault := summary == nil && window.recoveryNotified &&
		(window.currentState == shared.RelayDown || window.currentState == shared.RelayDegraded)
	window.windowStart = time.Time{}
	window.transitions = 0
	window.recoveryNotified = false
	a.relayAlerts[line] = window
	return window, true, summary, refault
}

func (a *App) recordRelayChanges(from shared.Server, changes []relayAutoChange, now time.Time) {
	refaults := map[string]map[string][]string{}
	recovered := map[string]map[string][]string{}
	var summaries []relayAlertWindowState
	seen := map[relayAutoChange]bool{}
	for _, change := range changes {
		if seen[change] {
			continue
		}
		seen[change] = true
		// Upstream downstream_down is a cascade of a root hop that already alerts;
		// keep it visible on routes/topology without duplicating Telegram alerts.
		if change.reason == "downstream_down" {
			continue
		}
		to, err := a.Store.Server(change.to)
		if err != nil {
			continue
		}
		line := relayLine{from.ID, to.ID}
		a.relayAlertsMu.Lock()
		if a.relayAlerts == nil {
			a.relayAlerts = map[relayLine]relayAlertWindowState{}
		}
		window, exists := a.relayAlerts[line]
		if exists {
			var summary *relayAlertWindowState
			var refault bool
			window, exists, summary, refault = a.expireRelayWindowLocked(line, window, now)
			if summary != nil {
				summaries = append(summaries, *summary)
			}
			if refault {
				if change.state == shared.RelayNormal {
					// Last notification was already "recovered" and the line is normal again:
					// clear silently without re-alerting fault or duplicating recovery.
					delete(a.relayAlerts, line)
					a.relayAlertsMu.Unlock()
					continue
				}
				addRelayGroup(refaults, window.currentState, window.lastReason, to.Name)
			}
		}
		switch change.state {
		case shared.RelayProbation:
			// Probation is an internal recovery step, never a standalone alert or flap.
			if exists {
				if window.pending && !window.alerted {
					// Already recovering before the debounce elapsed: drop the pending alert.
					delete(a.relayAlerts, line)
				} else {
					window.fromName, window.toName = from.Name, to.Name
					window.currentState = shared.RelayProbation
					a.relayAlerts[line] = window
				}
			}
		case shared.RelayNormal:
			if exists {
				if window.pending && !window.alerted {
					// Transient blip self-healed within the debounce window: stay silent.
					delete(a.relayAlerts, line)
				} else if window.alerted {
					window.fromName, window.toName = from.Name, to.Name
					if !window.windowStart.IsZero() {
						if window.currentState != shared.RelayNormal {
							window.transitions++
						}
						if !window.recoveryNotified {
							window.recoveryNotified = true
							addRelayGroup(recovered, shared.RelayNormal, "", to.Name)
						}
						window.currentState = shared.RelayNormal
						a.relayAlerts[line] = window
					} else {
						// Long outage (> 10 min) finally recovered: notify cleanly.
						delete(a.relayAlerts, line)
						addRelayGroup(recovered, shared.RelayNormal, "", to.Name)
					}
				}
			}
		case shared.RelayDown, shared.RelayDegraded:
			if !exists {
				a.relayAlerts[line] = relayAlertWindowState{
					fromID:        from.ID,
					fromName:      from.Name,
					toID:          to.ID,
					toName:        to.Name,
					pending:       true,
					pendingSince:  now,
					pendingState:  change.state,
					pendingReason: change.reason,
					currentState:  change.state,
					lastReason:    change.reason,
				}
			} else if window.pending && !window.alerted {
				window.fromName, window.toName = from.Name, to.Name
				window.pendingState = change.state
				window.pendingReason = change.reason
				window.currentState = change.state
				window.lastReason = change.reason
				a.relayAlerts[line] = window
			} else if window.alerted {
				window.fromName, window.toName = from.Name, to.Name
				if !window.windowStart.IsZero() {
					// Stepping down from down -> degraded is part of normal recovery, not flapping.
					if change.state != window.currentState &&
						!(window.currentState == shared.RelayDown && change.state == shared.RelayDegraded) {
						window.transitions++
					}
				}
				window.currentState = change.state
				window.lastReason = change.reason
				a.relayAlerts[line] = window
			}
		}
		a.relayAlertsMu.Unlock()
	}
	a.notifyRelaySummaries(summaries)
	a.notifyRelayGrouped(from.Name, refaults)
	a.notifyRelayGrouped(from.Name, recovered)
}

func addRelayGroup(grouped map[string]map[string][]string, state, reason, toName string) {
	reasons := grouped[state]
	if reasons == nil {
		reasons = map[string][]string{}
		grouped[state] = reasons
	}
	reasons[reason] = append(reasons[reason], toName)
}

func (a *App) notifyRelayGrouped(fromName string, grouped map[string]map[string][]string) {
	for _, state := range []string{shared.RelayDown, shared.RelayDegraded, shared.RelayProbation, shared.RelayNormal} {
		reasons := grouped[state]
		if len(reasons) == 0 {
			continue
		}
		var groups []string
		for reason, names := range reasons {
			slices.Sort(names)
			detail := strings.Join(names, "、")
			if text := relayReasonLabel(reason); text != "" {
				detail += "（" + text + "）"
			}
			groups = append(groups, detail)
		}
		slices.Sort(groups)
		action := "自动判定" + relayStateLabel(state)
		if state == shared.RelayNormal {
			action = "自动判定恢复"
		}
		a.notify("relayState", "", fmt.Sprintf("%s → %s：%s", fromName, strings.Join(groups, "；"), action))
	}
}

func relayReasonLabel(reason string) string {
	switch reason {
	case "downstream_down":
		return "下游不可用"
	case "slow_handshake":
		return "TCP 建连变慢"
	case "probe_loss":
		return "探测失败偏多"
	case "blackhole":
		return "上游多次未响应"
	case "probe_failed":
		return "TCP 探测失败"
	case "dial_failed":
		return "实际建连失败"
	case "recovering":
		return "观察期结束"
	default:
		return ""
	}
}

func (a *App) notifyRelaySummaries(windows []relayAlertWindowState) {
	slices.SortFunc(windows, func(x, y relayAlertWindowState) int {
		if c := strings.Compare(x.fromName, y.fromName); c != 0 {
			return c
		}
		return strings.Compare(x.toName, y.toName)
	})
	for _, window := range windows {
		if window.transitions < relayFlappingThreshold {
			continue
		}
		status := relayStateLabel(window.currentState)
		if window.currentState == shared.RelayProbation {
			status = "恢复观察中"
		}
		a.notify("relayState", "", fmt.Sprintf("%s → %s：10 分钟内切换 %d 次（当前%s）", window.fromName, window.toName, window.transitions, status))
	}
}

func (a *App) FlushRelayAlerts(now time.Time) {
	type readyByFrom struct {
		fromName string
		grouped  map[string]map[string][]string
	}
	readyMap := map[string]*readyByFrom{}
	var summaries []relayAlertWindowState

	a.relayAlertsMu.Lock()
	for key, window := range a.relayAlerts {
		if window.pending && !window.alerted && !now.Before(window.pendingSince.Add(relayAlertDebounce)) {
			entry := readyMap[window.fromID]
			if entry == nil {
				entry = &readyByFrom{fromName: window.fromName, grouped: map[string]map[string][]string{}}
				readyMap[window.fromID] = entry
			}
			addRelayGroup(entry.grouped, window.pendingState, window.pendingReason, window.toName)
			window.pending = false
			window.alerted = true
			window.windowStart = now
			window.transitions = 1
			window.currentState = window.pendingState
			a.relayAlerts[key] = window
			continue
		}
		updated, _, summary, refault := a.expireRelayWindowLocked(key, window, now)
		if summary != nil {
			summaries = append(summaries, *summary)
		}
		if refault {
			entry := readyMap[updated.fromID]
			if entry == nil {
				entry = &readyByFrom{fromName: updated.fromName, grouped: map[string]map[string][]string{}}
				readyMap[updated.fromID] = entry
			}
			addRelayGroup(entry.grouped, updated.currentState, updated.lastReason, updated.toName)
		}
	}
	a.relayAlertsMu.Unlock()

	var readyList []*readyByFrom
	for _, entry := range readyMap {
		readyList = append(readyList, entry)
	}
	slices.SortFunc(readyList, func(x, y *readyByFrom) int {
		return strings.Compare(x.fromName, y.fromName)
	})
	for _, entry := range readyList {
		a.notifyRelayGrouped(entry.fromName, entry.grouped)
	}
	a.notifyRelaySummaries(summaries)
}
