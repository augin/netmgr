// Package config загружает и сохраняет конфигурацию netmgr.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"netmgr/internal/auth"
)

const (
	// DefaultConfigPath — путь к конфигурационному файлу.
	DefaultConfigPath = "/etc/netmgr/config.json"
	// DefaultStateDir — каталог с состоянием (правила nftables, резервные копии).
	DefaultStateDir = "/var/lib/netmgr"
	// DefaultLogDir — каталог журнала аудита.
	DefaultLogDir = "/var/log/netmgr"
)

// Config — параметры службы.
type Config struct {
	// ListenHTTP — адрес HTTP-слушателя (редирект на HTTPS), например ":80".
	ListenHTTP string `json:"listen_http"`
	// ListenHTTPS — адрес HTTPS-слушателя, например ":443".
	ListenHTTPS string `json:"listen_https"`
	// TLSCert / TLSKey — сертификат и ключ TLS (создаются автоматически).
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`

	// Username — имя администратора.
	Username string `json:"username"`
	// PasswordHash — PBKDF2-SHA256 хеш пароля.
	PasswordHash string `json:"password_hash"`
	// SessionTTLHours — время жизни сессии в часах.
	SessionTTLHours int `json:"session_ttl_hours"`
	// RevertSeconds — задержка автоската сетевых настроек, если не подтвердить.
	RevertSeconds int `json:"revert_seconds"`

	// InterfacesFile — путь к /etc/network/interfaces.
	InterfacesFile string `json:"interfaces_file"`
	// StateFile — путь к файлу состояния файрвола (JSON).
	StateFile string `json:"state_file"`
	// RulesFile — путь к сгенерированному правилу nftables (для отладки).
	RulesFile string `json:"rules_file"`
	// AuditFile — путь к журналу аудита.
	AuditFile string `json:"audit_file"`
	// BackupDir — каталог резервных копий конфигурации сети.
	BackupDir string `json:"backup_dir"`
	// SysctlFile — файл sysctl для включения IP-форвардинга.
	SysctlFile string `json:"sysctl_file"`

	// InterfaceLabels — человекочитаемые названия интерфейсов (WAN, LAN…).
	// Ключ — имя интерфейса в системе, значение — название.
	InterfaceLabels map[string]string `json:"interface_labels"`

	// NFTBinary / IPBinary — пути к внешним утилитам (ищутся в PATH).
	NFTBinary string `json:"nft_binary"`
	IPBinary  string `json:"ip_binary"`
}

// Default возвращает конфигурацию со значениями по умолчанию
// (порты 80 и 443, /etc/network/interfaces, nftables).
func Default() *Config {
	return &Config{
		ListenHTTP:      ":80",
		ListenHTTPS:     ":443",
		TLSCert:         "/etc/netmgr/tls/cert.pem",
		TLSKey:          "/etc/netmgr/tls/key.pem",
		Username:        "admin",
		SessionTTLHours: 12,
		RevertSeconds:   90,
		InterfacesFile:  "/etc/network/interfaces",
		StateFile:       DefaultStateDir + "/state.json",
		RulesFile:       DefaultStateDir + "/netmgr.nft",
		AuditFile:       DefaultLogDir + "/audit.log",
		BackupDir:       DefaultStateDir + "/backups",
		SysctlFile:      "/etc/sysctl.d/90-netmgr.conf",
		NFTBinary:       "nft",
		IPBinary:        "ip",
	}
}

// Load читает конфигурацию из path. Если файла нет или в нём не задан пароль,
// генерируется случайный пароль администратора; он возвращается в
// generatedPassword и хешируется в конфигурации.
func Load(path string) (cfg *Config, generatedPassword string, err error) {
	cfg = Default()

	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, "", fmt.Errorf("чтение конфигурации: %w", err)
		}
	} else if err := json.Unmarshal(data, cfg); err != nil {
		return nil, "", fmt.Errorf("разбор конфигурации %s: %w", path, err)
	}
	cfg.applyDefaults()

	// Пароль администратора обязателен: если не задан — генерируем.
	if cfg.PasswordHash == "" {
		pass, hash, err := auth.GeneratePasswordHash()
		if err != nil {
			return nil, "", err
		}
		cfg.PasswordHash = hash
		generatedPassword = pass
	}
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}
	if generatedPassword != "" {
		if err := Save(path, cfg); err != nil {
			return nil, "", err
		}
	}
	return cfg, generatedPassword, nil
}

func (c *Config) applyDefaults() {
	d := Default()
	if c.ListenHTTP == "" {
		c.ListenHTTP = d.ListenHTTP
	}
	if c.ListenHTTPS == "" {
		c.ListenHTTPS = d.ListenHTTPS
	}
	if c.TLSCert == "" {
		c.TLSCert = d.TLSCert
	}
	if c.TLSKey == "" {
		c.TLSKey = d.TLSKey
	}
	if c.Username == "" {
		c.Username = d.Username
	}
	if c.SessionTTLHours <= 0 {
		c.SessionTTLHours = d.SessionTTLHours
	}
	if c.RevertSeconds <= 0 {
		c.RevertSeconds = d.RevertSeconds
	}
	if c.InterfacesFile == "" {
		c.InterfacesFile = d.InterfacesFile
	}
	if c.StateFile == "" {
		c.StateFile = d.StateFile
	}
	if c.RulesFile == "" {
		c.RulesFile = d.RulesFile
	}
	if c.AuditFile == "" {
		c.AuditFile = d.AuditFile
	}
	if c.BackupDir == "" {
		c.BackupDir = d.BackupDir
	}
	if c.SysctlFile == "" {
		c.SysctlFile = d.SysctlFile
	}
	if c.NFTBinary == "" {
		c.NFTBinary = d.NFTBinary
	}
	if c.IPBinary == "" {
		c.IPBinary = d.IPBinary
	}
}

// Validate проверяет обязательные поля.
func (c *Config) Validate() error {
	if c.ListenHTTP == "" && c.ListenHTTPS == "" {
		return fmt.Errorf("не задан ни один адрес для прослушивания")
	}
	if c.Username == "" {
		return fmt.Errorf("не задано имя пользователя")
	}
	if c.PasswordHash == "" {
		return fmt.Errorf("не задан пароль администратора")
	}
	if c.InterfacesFile == "" {
		return fmt.Errorf("не задан путь к конфигурации интерфейсов")
	}
	return ValidateInterfaceLabels(c.InterfaceLabels)
}

// ValidateInterfaceLabels проверяет названия интерфейсов.
func ValidateInterfaceLabels(labels map[string]string) error {
	for name, label := range labels {
		if name == "" || len(name) > 15 {
			return fmt.Errorf("недопустимое имя интерфейса %q", name)
		}
		if label == "" {
			return fmt.Errorf("пустое название интерфейса %q", name)
		}
		if len(label) > 48 {
			return fmt.Errorf("слишком длинное название интерфейса %q (максимум 48 символов)", name)
		}
		if strings.ContainsAny(label, "\"\\\n\r\t") {
			return fmt.Errorf("название интерфейса %q содержит недопустимые символы", name)
		}
	}
	return nil
}

// Save записывает конфигурацию в path с правами 0600.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("создание каталога конфигурации: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("запись конфигурации: %w", err)
	}
	return os.Rename(tmp, path)
}

// EnsureDirs создаёт рабочие каталоги службы.
func (c *Config) EnsureDirs() error {
	for _, dir := range []string{
		filepath.Dir(c.StateFile),
		filepath.Dir(c.RulesFile),
		filepath.Dir(c.AuditFile),
		c.BackupDir,
		filepath.Dir(c.TLSCert),
		filepath.Dir(DefaultConfigPath),
	} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("создание каталога %s: %w", dir, err)
		}
	}
	return nil
}
