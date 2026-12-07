package api

import (
	"encoding/json"
	"luci-nginx-web-ui/internal/nginx"
)

func (m *manager) logs(a arguments) response {
	source, id := a.text("source"), a.text("id")
	limit := 50
	if v := a["limit"]; v != nil && (json.Unmarshal(v, &limit) != nil || limit < 1 || limit > 100) {
		return invalid()
	}
	if source == "renewal" {
		if m.jobs == nil {
			return failure("unavailable", "certificate scheduler unavailable")
		}
		return response{"ok": true, "entries": m.jobs.RecentEvents(id, limit), "schedulerRunning": !m.jobs.Stopped()}
	}
	if source != "access" && source != "error" || a["id"] != nil {
		return invalid()
	}
	rows, e := nginx.ReadLog(m.p.Layout, source, limit)
	if e != nil {
		return failure("unavailable", "private log unavailable")
	}
	r := response{"ok": true, "entries": rows}
	if source == "access" {
		r["collection"] = "unknown"
		if s, e := m.engine.Status(); e == nil && s.AccessLogging != nil {
			if *s.AccessLogging {
				r["collection"] = "active"
			} else {
				r["collection"] = "off"
			}
		}
	}
	return r
}
