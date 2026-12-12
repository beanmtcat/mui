package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"mui/internal/shared"
)

const (
	healthSettingsKey           = "health_settings"
	healthDockerHubCredsKey     = "health_dockerhub_creds"
	maxHealthRiskyPorts         = 64
	maxHealthRiskyPortNameRunes = 32
	maxDockerHubUserRunes       = 128
	maxDockerHubPassRunes       = 512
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
		ImageScanEnabled: true,
		RiskyPorts:       defaultHealthRiskyPorts(),
	}
}

type storedDockerHubCreds struct {
	Username    string `json:"username"`
	PasswordEnc string `json:"passwordEnc"`
}

func (s *Store) loadStoredDockerHubCreds() (storedDockerHubCreds, error) {
	var raw string
	err := s.DB.QueryRow(`SELECT value FROM mui_settings WHERE key=$1`, healthDockerHubCredsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return storedDockerHubCreds{}, nil
	}
	if err != nil {
		return storedDockerHubCreds{}, err
	}
	var out storedDockerHubCreds
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return storedDockerHubCreds{}, nil
	}
	out.Username = shared.SanitizeHealthField(out.Username, maxDockerHubUserRunes)
	return out, nil
}

func (s *Store) saveDockerHubCreds(username, passwordPlain string) error {
	cleanUser := shared.SanitizeHealthField(username, maxDockerHubUserRunes)
	if cleanUser == "" || passwordPlain == "" {
		return s.clearDockerHubCreds()
	}
	enc, err := s.Encrypt(passwordPlain)
	if err != nil {
		return err
	}
	rec := storedDockerHubCreds{
		Username:    cleanUser,
		PasswordEnc: enc,
	}
	_, err = s.DB.Exec(
		`INSERT INTO mui_settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		healthDockerHubCredsKey, Marshal(rec),
	)
	return err
}

func (s *Store) clearDockerHubCreds() error {
	_, err := s.DB.Exec(`DELETE FROM mui_settings WHERE key=$1`, healthDockerHubCredsKey)
	return err
}

func (s *Store) loadDecryptedDockerHubCreds() (username, password string, ok bool, err error) {
	rec, err := s.loadStoredDockerHubCreds()
	if err != nil {
		return "", "", false, err
	}
	if rec.Username == "" || rec.PasswordEnc == "" {
		return "", "", false, nil
	}
	plain, err := s.Decrypt(rec.PasswordEnc)
	if err != nil {
		return "", "", false, err
	}
	if plain == "" {
		return "", "", false, nil
	}
	return rec.Username, plain, true, nil
}

func (a *App) loadDockerHubCredsForScan() (string, string) {
	user, pass, ok, err := a.Store.loadDecryptedDockerHubCreds()
	if err != nil {
		log.Printf("health load dockerhub creds: %v", err)
		return "", ""
	}
	if !ok {
		return "", ""
	}
	return user, pass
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
		ImageScanEnabled *bool                     `json:"imageScanEnabled"`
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
	if stored.ImageScanEnabled != nil {
		cfg.ImageScanEnabled = *stored.ImageScanEnabled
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
	now := a.healthClockNow()
	vd := a.versionDataStatus(now, false, 0)
	trivy := a.TrivyStatus(now)
	dockerHub := &shared.HealthDockerHubStatus{}
	if rec, err := a.Store.loadStoredDockerHubCreds(); err == nil && rec.Username != "" && rec.PasswordEnc != "" {
		dockerHub.Configured = true
		dockerHub.Username = rec.Username
	}
	return shared.HealthSettingsResponse{
		RefreshIndex:      cfg.RefreshIndex,
		FetchVersionData:  cfg.FetchVersionData,
		ImageScanEnabled:  cfg.ImageScanEnabled,
		RiskyPorts:        ports,
		DefaultRiskyPorts: defaultHealthRiskyPorts(),
		VersionData:       &vd,
		DockerHub:         dockerHub,
		Trivy:             &trivy,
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
		RefreshIndex      *bool                     `json:"refreshIndex"`
		FetchVersionData  *bool                     `json:"fetchVersionData"`
		ImageScanEnabled  *bool                     `json:"imageScanEnabled"`
		RiskyPorts        *[]shared.HealthRiskyPort `json:"riskyPorts"`
		ResetRiskyPorts   bool                      `json:"resetRiskyPorts"`
		DockerHubUsername *string                   `json:"dockerHubUsername"`
		DockerHubPassword *string                   `json:"dockerHubPassword"`
		ClearDockerHub    bool                      `json:"clearDockerHub"`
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
	if in.ImageScanEnabled != nil {
		cfg.ImageScanEnabled = *in.ImageScanEnabled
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

	// Validate Docker Hub credential mutations before persisting any changes.
	dockerHubAction := ""
	var saveHubUser, saveHubPass string
	if in.ClearDockerHub {
		dockerHubAction = "cleared"
	} else if in.DockerHubUsername != nil || in.DockerHubPassword != nil {
		existing, err := a.Store.loadStoredDockerHubCreds()
		if err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
		user := existing.Username
		if in.DockerHubUsername != nil {
			user = shared.SanitizeHealthField(*in.DockerHubUsername, 0)
			if utf8.RuneCountInString(user) > maxDockerHubUserRunes {
				errorJSON(w, 400, fmt.Sprintf("Docker Hub 用户名不能超过 %d 个字符", maxDockerHubUserRunes))
				return
			}
		}
		pass := ""
		if in.DockerHubPassword != nil {
			pass = *in.DockerHubPassword
			if strings.ContainsAny(pass, "\r\n\x00") {
				errorJSON(w, 400, "Docker Hub 密码或访问令牌包含非法换行或控制字符")
				return
			}
			if utf8.RuneCountInString(pass) > maxDockerHubPassRunes {
				errorJSON(w, 400, fmt.Sprintf("Docker Hub 密码或访问令牌不能超过 %d 个字符", maxDockerHubPassRunes))
				return
			}
		}
		if user == "" && pass == "" {
			// Nothing provided; ignore empty form submission unless explicitly cleared.
		} else if user == "" {
			errorJSON(w, 400, "请填写 Docker Hub 用户名")
			return
		} else if pass != "" {
			saveHubUser = user
			saveHubPass = pass
			dockerHubAction = "updated"
		} else if existing.PasswordEnc != "" {
			// Updating username while retaining previously stored encrypted password.
			plain, decErr := a.Store.Decrypt(existing.PasswordEnc)
			if decErr != nil || plain == "" {
				errorJSON(w, 400, "已保存的凭据无法读取，请重新填写密码或访问令牌")
				return
			}
			saveHubUser = user
			saveHubPass = plain
			dockerHubAction = "updated"
		} else {
			errorJSON(w, 400, "请填写 Docker Hub 密码或只读访问令牌")
			return
		}
	}

	if err := a.Store.saveHealthSettings(cfg); err != nil {
		errorJSON(w, 500, err.Error())
		return
	}
	switch dockerHubAction {
	case "cleared":
		if err := a.Store.clearDockerHubCreds(); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
	case "updated":
		if err := a.Store.saveDockerHubCreds(saveHubUser, saveHubPass); err != nil {
			errorJSON(w, 500, err.Error())
			return
		}
	}

	auditMsg := fmt.Sprintf(
		"refreshIndex=%v fetchVersionData=%v imageScanEnabled=%v riskyPorts=%d resetRiskyPorts=%v",
		cfg.RefreshIndex, cfg.FetchVersionData, cfg.ImageScanEnabled, len(cfg.RiskyPorts), in.ResetRiskyPorts,
	)
	if dockerHubAction == "cleared" {
		auditMsg += " dockerHub=cleared"
	} else if dockerHubAction == "updated" {
		auditMsg += fmt.Sprintf(" dockerHub=updated(user=%s)", saveHubUser)
	}
	a.auditRequest(r, "settings.health", healthSettingsKey, auditMsg)
	writeJSON(w, 200, a.toHealthSettingsResponse(cfg))
}
