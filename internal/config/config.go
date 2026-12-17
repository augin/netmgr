// Package config загружает и сохраняет конфигурацию netmgr.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/vpn"
)

const (
	// DefaultConfigPath — путь к конфигурационному файлу.
	DefaultConfigPath = "/etc/netmgr/config.json"
	// DefaultStateDir — каталог с состоянием (правила nftables, резервные копии).
	DefaultStateDir = "/var/lib/netmgr"
	// DefaultLogDir — каталог журнала аудита.
	DefaultLogDir = "/var/log/netmgr"
)

// VPNClientMeta — служебные данные клиента сервера VPN:
// имя для списка, приватный ключ для экспорта .conf и состояние
// включённости (выключенный пир хранится в парковке — Peer).
type VPNClientMeta struct {
	Name       string    `json:"name,omitempty"`
	PrivateKey string    `json:"private_key,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	Peer       *vpn.Peer `json:"peer,omitempty"` // пир в парковке при Disabled
	// Signature — маскировочные пакеты I1–I5 клиента (как в awg-manager:
	// сигнатура принадлежит пиру, а не серверу).
	Signature *VPNClientSignature `json:"signature,omitempty"`
}

// VPNClientSignature — сигнатура клиента AWG: профиль и CPS-строки I1–I5.
type VPNClientSignature struct {
	Profile string `json:"profile,omitempty"`
	I1      string `json:"i1,omitempty"`
	I2      string `json:"i2,omitempty"`
	I3      string `json:"i3,omitempty"`
	I4      string `json:"i4,omitempty"`
	I5      string `json:"i5,omitempty"`
}

// Empty сообщает, что сигнатура не задана.
func (s *VPNClientSignature) Empty() bool {
	return s == nil || (s.I1 == "" && s.I2 == "" && s.I3 == "" && s.I4 == "" && s.I5 == "")
}

// Режимы NAT сервера VPN.
const (
	VPNNATModeFull     = "full"     // весь трафик клиентов
	VPNNATModeInternet = "internet" // только до публичных адресов
	VPNNATModeNone     = "none"     // без NAT
)

// VPNServerMeta — служебные данные сервера VPN (хранятся вне .conf,
// сам конфигурационный файл остаётся в нативном формате wg-quick).
type VPNServerMeta struct {
	// EndpointHost — хост для подключения в .conf клиентов (без порта).
	EndpointHost string `json:"endpoint_host,omitempty"`
	// NatMode — режим NAT: full | internet | none.
	NatMode string `json:"nat_mode,omitempty"`
	// Nat — устаревшее булево поле (миграция в NatMode).
	Nat bool `json:"nat,omitempty"`
	// LANAccess — подсети LAN, доступные клиентам этого сервера.
	LANAccess []string `json:"lan_access,omitempty"`
	// DomainRouting — маршрутизация по доменам (firc) для клиентов:
	// их DNS уходит в прокси firc, домены получают адреса из его пула
	// и маршрутизируются по группам.
	DomainRouting bool `json:"domain_routing,omitempty"`
	// Clients — метки клиентов, ключ — публичный ключ клиента.
	Clients map[string]VPNClientMeta `json:"clients,omitempty"`
}

// NATModeValue возвращает режим NAT с миграцией старого bool-поля.
func (m VPNServerMeta) NATModeValue() string {
	switch m.NatMode {
	case VPNNATModeFull, VPNNATModeInternet, VPNNATModeNone:
		return m.NatMode
	}
	if m.Nat {
		return VPNNATModeFull
	}
	return VPNNATModeNone
}

// VPNServerKey — ключ метаданных сервера в конфигурации ("kind:id").
func VPNServerKey(kind, id string) string {
	return kind + ":" + id
}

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

	// VPNServers — служебные данные серверов VPN (настройки доступа,
	// метки клиентов). Ключ — config.VPNServerKey(kind, id).
	VPNServers map[string]VPNServerMeta `json:"vpn_servers,omitempty"`

	// NFTBinary / IPBinary — пути к внешним утилитам (ищутся в PATH).
	NFTBinary string `json:"nft_binary"`
	IPBinary  string `json:"ip_binary"`

	// TLSMode — способ получения TLS-сертификата:
	// self-signed (самоподписанный), custom (свой сертификат), acme (Let's Encrypt).
	TLSMode string `json:"tls_mode"`
	// ACME — настройки выпуска сертификатов (Let's Encrypt и совместимые).
	ACME ACMEConfig `json:"acme"`
}

// Режимы TLS.
const (
	TLSModeSelfSigned = "self-signed"
	TLSModeCustom     = "custom"
	TLSModeACME       = "acme"
)

// ACMEConfig — настройки выпуска сертификатов ACME.
type ACMEConfig struct {
	Email     string   `json:"email"`
	Domains   []string `json:"domains"`
	Directory string   `json:"directory"`
	KeyType   string   `json:"key_type"` // ecdsa | rsa
	AutoRenew bool     `json:"auto_renew"`
	RenewDays int      `json:"renew_days"` // за сколько дней до истечения продлевать
	// Файлы аккаунтового ключа и выданного сертификата.
	AccountKey string `json:"account_key"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	// Сведения о последней попытке выпуска.
	LastError string `json:"last_error,omitempty"`
	LastIssue string `json:"last_issue,omitempty"` // RFC3339
}

// ActiveTLS возвращает пути к активным файлам сертификата и ключа.
func (c *Config) ActiveTLS() (cert, key string) {
	if c.TLSMode == TLSModeACME {
		return c.ACME.CertFile, c.ACME.KeyFile
	}
	return c.TLSCert, c.TLSKey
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
		TLSMode:         TLSModeSelfSigned,
		ACME: ACMEConfig{
			Directory:  "https://acme-v02.api.letsencrypt.org/directory",
			KeyType:    "ecdsa",
			AutoRenew:  true,
			RenewDays:  30,
			AccountKey: "/etc/netmgr/tls/acme-account.key",
			CertFile:   "/etc/netmgr/tls/acme-cert.pem",
			KeyFile:    "/etc/netmgr/tls/acme-key.pem",
		},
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
	if c.TLSMode == "" {
		c.TLSMode = d.TLSMode
	}
	if c.ACME.Directory == "" {
		c.ACME.Directory = d.ACME.Directory
	}
	if c.ACME.KeyType == "" {
		c.ACME.KeyType = d.ACME.KeyType
	}
	if c.ACME.RenewDays == 0 {
		c.ACME.RenewDays = d.ACME.RenewDays
	}
	if c.ACME.AccountKey == "" {
		c.ACME.AccountKey = d.ACME.AccountKey
	}
	if c.ACME.CertFile == "" {
		c.ACME.CertFile = d.ACME.CertFile
	}
	if c.ACME.KeyFile == "" {
		c.ACME.KeyFile = d.ACME.KeyFile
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
	if err := ValidateInterfaceLabels(c.InterfaceLabels); err != nil {
		return err
	}
	return c.validateTLS()
}

// validateTLS проверяет настройки TLS и ACME.
func (c *Config) validateTLS() error {
	switch c.TLSMode {
	case TLSModeSelfSigned, TLSModeCustom, TLSModeACME:
	case "":
		c.TLSMode = TLSModeSelfSigned
	default:
		return fmt.Errorf("режим TLS должен быть self-signed, custom или acme")
	}
	if c.TLSMode != TLSModeACME {
		return nil
	}
	a := &c.ACME
	if strings.TrimSpace(a.Email) == "" {
		return fmt.Errorf("для ACME укажите email")
	}
	if len(a.Domains) == 0 {
		return fmt.Errorf("для ACME укажите домены")
	}
	for _, d := range a.Domains {
		if !strings.Contains(d, ".") || strings.ContainsAny(d, " /\t\n") {
			return fmt.Errorf("некорректный домен %q", d)
		}
	}
	if !strings.HasPrefix(a.Directory, "https://") {
		return fmt.Errorf("каталог ACME должен начинаться с https://")
	}
	if a.KeyType != "ecdsa" && a.KeyType != "rsa" {
		return fmt.Errorf("тип ключа должен быть ecdsa или rsa")
	}
	if a.RenewDays < 1 || a.RenewDays > 89 {
		return fmt.Errorf("срок продления должен быть в диапазоне 1–89 дней")
	}
	return nil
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
