package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"unicode/utf8"

	"mui/internal/shared"
)

const (
	healthSettingsKey           = "health_settings"
	maxHealthRiskyPorts         = 64
	maxHealthRiskyPortNameRunes = 32
)

func defaultHealthRiskyPorts() []shared.HealthRiskyPort {
	return []shared.HealthRiskyPort{
		{Port: 2375, Name: "Docker API（未加密）"},
		{Port: 2376, Name: "Docker API (TLS)"},
		{Port: 2379, Name: "etcd"},
		{Port: 3306, Name: "MySQL"},
		{Port: 5432, Name: "PostgreSQL"},
		{Port: 6379, Name: "Redis"},
		{Port: 9200, Name: "Elasticsearch"},
		{Port: 10250, Name: "Kubelet"},
		{Port: 11211, Name: "Memcached"},
		{Port: 27017, Name: "MongoDB"},
	}
}

func defaultHealthSettings() shared.HealthSettings {
	return shared.HealthSettings{
		RefreshIndex:     true,
		FetchVersionData: true,
		RiskyPorts:       defaultHealthRiskyPorts(),
	}
}

func validateHealthRiskyPorts(raw []shared.HealthRiskyPort) ([]shared.HealthRiskyPort, error) {
	if len(raw) > maxHealthRiskyPorts {
		return nil, fmt.Errorf("高危服务端口清单最多支持 %d 条", maxHealthRiskyPorts)
	}
	seen := make(map[int]bool, len(raw))
	out := make([]shared.HealthRiskyPort, 0, len(raw))
	for _, item := range raw {
		if item.Port < 1 || item.Port > 65535 {
			return nil, fmt.Errorf("端口 %d 无效，端口号需在 1–65535 之间", item.Port)
		}
		if seen[item.Port] {
			return nil, fmt.Errorf("端口 %d 重复", item.Port)
		}
		name := shared.SanitizeHealthField(item.Name, 0)
		nameLen := utf8.RuneCountInString(name)
		if nameLen == 0 {
			return nil, fmt.Errorf("端口 %d 缺少服务名称", item.Port)
		}
		if nameLen > maxHealthRiskyPortNameRunes {
			return nil, fmt.Errorf("端口 %d 的服务名称不能超过 %d 个字符", item.Port, maxHealthRiskyPortNameRunes)
		}
		seen[item.Port] = true
		out = append(out, shared.HealthRiskyPort{Port: item.Port, Name: name})
	}
	slices.SortFunc(out, func(a, b shared.HealthRiskyPort) int {
		return a.Port - b.Port
	})
	return out, nil
}

func buildRiskyServicePortMap(ports []shared.HealthRiskyPort) map[int]riskyServiceSpec {
	m := make(map[int]riskyServiceSpec, len(ports))
	for _, p := range ports {
		if p.Port < 1 || p.Port > 65535 {
			continue
		}
		sev := shared.HealthSeverityHigh
		if p.Port == 2375 {
			sev = shared.HealthSeverityCritical
		}
		m[p.Port] = riskyServiceSpec{
			Name:     p.Name,
			Severity: sev,
		}
	}
	return m
}

func (s *Store) loadHealthSettings() (shared.HealthSettings, error) {
	cfg := defaultHealthSettings()
	var raw string
	err := s.DB.QueryRow(`SELECT value FROM mui_settings WHERE key=$1`, healthSettingsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	var stored struct {
		RefreshIndex     *bool                     `json:"refreshIndex"`
		FetchVersionData *bool                     `json:"fetchVersionData"`
		RiskyPorts       *[]shared.HealthRiskyPort `json:"riskyPorts"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return defaultHealthSettings(), nil
	}
	if stored.RefreshIndex != nil {
		cfg.RefreshIndex = *stored.RefreshIndex
	}
	if stored.FetchVersionData != nil {
		cfg.FetchVersionData = *stored.FetchVersionData
	}
	if stored.RiskyPorts != nil {
		clean, err := validateHealthRiskyPorts(*stored.RiskyPorts)
		if err == nil {
			cfg.RiskyPorts = clean
		}
	}
	return cfg, nil
}

func (s *Store) saveHealthSettings(cfg shared.HealthSettings) error {
	if cfg.RiskyPorts == nil {
		cfg.RiskyPorts = []shared.HealthRiskyPort{}
	}
	_, err := s.DB.Exec(
		`INSERT INTO mui_settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		healthSettingsKey, Marshal(cfg),
	)
	return err
}

func (a *App) toHealthSettingsResponse(cfg shared.HealthSettings) shared.HealthSettingsResponse {
	ports := cfg.RiskyPorts
	if ports == nil {
		ports = []shared.HealthRiskyPort{}
	}
	vd := a.versionDataStatus(a.healthClockNow(), false, 0)
	return shared.HealthSettingsResponse{
		RefreshIndex:      cfg.RefreshIndex,
		FetchVersionData:  cfg.FetchVersionData,
		RiskyPorts:        ports,
		DefaultRiskyPorts: defaultHealthRiskyPorts(),
		VersionData:       &vd,
	}
}

// healthSetting handles GET and PUT /api/settings/health.
func (a *App) healthSetting(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg, err := a.Store.loadHealthSettings()
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, a.toHealthSettingsResponse(cfg))
		return
	}

	var in struct {
		RefreshIndex     *bool                     `json:"refreshIndex"`
		FetchVersionData *bool                     `json:"fetchVersionData"`
		RiskyPorts       *[]shared.HealthRiskyPort `json:"riskyPorts"`
		ResetRiskyPorts  bool                      `json:"resetRiskyPorts"`
	}
	if !readJSON(w, r, &in) {
		return
	}

	cfg, err := a.Store.loadHealthSettings()
	if err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	if in.RefreshIndex != nil {
		cfg.RefreshIndex = *in.RefreshIndex
	}
	if in.FetchVersionData != nil {
		cfg.FetchVersionData = *in.FetchVersionData
	}
	if in.ResetRiskyPorts {
		cfg.RiskyPorts = defaultHealthRiskyPorts()
	} else if in.RiskyPorts != nil {
		validated, err := validateHealthRiskyPorts(*in.RiskyPorts)
		if err != nil {
			errorJSON(w, 400, err.Error())
			return
		}
		cfg.RiskyPorts = validated
	}

	if err := a.Store.saveHealthSettings(cfg); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	a.auditRequest(r, "settings.health", healthSettingsKey, fmt.Sprintf(
		"refreshIndex=%v fetchVersionData=%v riskyPorts=%d resetRiskyPorts=%v",
		cfg.RefreshIndex, cfg.FetchVersionData, len(cfg.RiskyPorts), in.ResetRiskyPorts,
	))
	writeJSON(w, 200, a.toHealthSettingsResponse(cfg))
}
