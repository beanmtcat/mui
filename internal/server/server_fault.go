package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"mui/internal/shared"
)

func canMarkServerFault(s shared.Server, hasNodes bool) bool {
	return shared.HasRole(s, shared.RoleEntry) ||
		shared.HasRole(s, shared.RoleLine) ||
		shared.HasRole(s, shared.RoleExit) ||
		hasNodes
}

func (a *App) serverFault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validServerID(id) || !a.serverExists(id) {
		errorJSON(w, 404, "服务器不存在")
		return
	}

	if r.Method == http.MethodDelete {
		unlock := a.lockServer(id)
		cur, err := a.Store.Server(id)
		if err != nil {
			unlock()
			errorJSON(w, 404, "服务器不存在")
			return
		}
		wasActive := shared.ServerFaultActive(cur, time.Now())
		cur.FaultMark = nil
		if err := a.Store.PutServer(cur); err != nil {
			unlock()
			errorJSON(w, 500, err.Error())
			return
		}
		unlock()
		a.invalidatePublicStatusSnapshot()
		msg := fmt.Sprintf("%s 已解除故障标记", cur.Name)
		a.auditRequest(r, "server.fault.clear", cur.ID, msg)
		if wasActive {
			a.notify("relayState", "", msg)
		}
		writeJSON(w, 200, cur)
		return
	}

	var in struct {
		Note  string     `json:"note"`
		Until *time.Time `json:"until,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > 200 {
		errorJSON(w, 400, "备注不能超过 200 个字符")
		return
	}
	now := time.Now().UTC()
	var until *time.Time
	if in.Until != nil {
		u := time.UnixMilli(in.Until.UnixMilli()).UTC()
		if !u.After(now) || u.Year() > 9999 {
			errorJSON(w, 400, "到期时间必须在将来")
			return
		}
		until = &u
	}

	unlock := a.lockServer(id)
	cur, err := a.Store.Server(id)
	if err != nil {
		unlock()
		errorJSON(w, 404, "服务器不存在")
		return
	}
	nodes, err := a.Store.Nodes(id)
	if err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	hasNodes := slices.ContainsFunc(nodes, func(n shared.Node) bool { return !n.Deleting })
	if !canMarkServerFault(cur, hasNodes) {
		unlock()
		if shared.HasRole(cur, shared.RoleTransit) {
			errorJSON(w, 400, "中转服务器请使用中转故障设置")
			return
		}
		errorJSON(w, 400, "只有入口或落地服务器可以标记故障")
		return
	}

	cur.FaultMark = &shared.ServerFaultMark{
		Note:  note,
		Since: now,
		Until: until,
	}
	if err := a.Store.PutServer(cur); err != nil {
		unlock()
		errorJSON(w, 500, err.Error())
		return
	}
	unlock()

	a.invalidatePublicStatusSnapshot()
	msg := fmt.Sprintf("%s 已标记故障", cur.Name)
	if note != "" {
		msg += "：" + note
	}
	if until != nil {
		loc := a.Store.timeLocation()
		msg += fmt.Sprintf("（至 %s）", until.In(loc).Format("2006-01-02 15:04"))
	}
	a.auditRequest(r, "server.fault.set", cur.ID, msg)
	a.notify("relayState", "", msg)
	writeJSON(w, 200, cur)
}
