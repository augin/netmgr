// Package dnsresolve: глобальные DNS-настройки и локальный форвардер
// с шифрованием (DoT — DNS over TLS, RFC 7858).
package dnsresolve

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Режимы работы DNS.
const (
	ModeSystem  = "system"  // не управлять (как в системе)
	ModeManaged = "managed" // управлять списком серверов
)

// Mode — режим работы DNS.
type Mode = string

// Типы серверов.
const (
	TypePlain = "plain" // обычный DNS
	TypeDoT   = "dot"   // DNS-over-TLS
)

// ResolvConf — файл резолвера системы.
const ResolvConf = "/etc/resolv.conf"

// Server — DNS-сервер в списке (как карточка в Keenetic).
type Server struct {
	ID        string `json:"id"`
	Type      string `json:"type"`      // plain | dot
	Address   string `json:"address"`   // IP-адрес сервера
	Port      int    `json:"port"`      // 53 (plain) или 853 (DoT)
	FQDN      string `json:"fqdn"`      // имя для проверки TLS-сертификата (DoT)
	Interface string `json:"interface"` // выход через интерфейс ("" — любой)
	Domain    string `json:"domain"`    // суффикс домена ("" — все запросы)
}

// UnmarshalJSON принимает и старый строковый формат
// ("1.1.1.1", "1.1.1.1@853#имя"), и новую структуру.
func (s *Server) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var spec string
		if err := json.Unmarshal(data, &spec); err != nil {
			return err
		}
		*s = parseSpec(spec)
		return nil
	}
	type plain Server // защита от рекурсии
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*s = Server(p)
	return nil
}

// parseSpec разбирает строковую спецификацию: [адрес][:порт][#имя TLS].
func parseSpec(spec string) Server {
	s := Server{Type: TypePlain}
	if i := strings.Index(spec, "#"); i >= 0 {
		s.FQDN = strings.TrimSpace(spec[i+1:])
		spec = spec[:i]
	}
	s.Type = TypeDoT
	if i := strings.Index(spec, "@"); i >= 0 {
		if p, err := strconv.Atoi(strings.TrimSpace(spec[i+1:])); err == nil {
			s.Port = p
		}
		spec = spec[:i]
	}
	if host, port, err := net.SplitHostPort(spec); err == nil {
		s.Address = host
		if p, err := strconv.Atoi(port); err == nil {
			s.Port = p
		}
	} else {
		s.Address = strings.TrimSpace(spec)
	}
	if s.FQDN == "" {
		s.FQDN = s.Address
	}
	if s.Port == 0 {
		s.Port = 853
	}
	return s
}

// Provider — набор DNS-серверов провайдера (как в Keenetic).
type Provider struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Plain []string `json:"plain"` // адреса обычных серверов
	DoT   []string `json:"dot"`   // спецификации DoT
}

// Catalog — предустановленные провайдеры для быстрого добавления.
var Catalog = []Provider{
	{
		ID:    "cloudflare",
		Name:  "Cloudflare",
		Plain: []string{"1.1.1.1", "1.0.0.1"},
		DoT:   []string{"1.1.1.1#cloudflare-dns.com", "1.0.0.1#cloudflare-dns.com"},
	},
	{
		ID:    "google",
		Name:  "Google",
		Plain: []string{"8.8.8.8", "8.8.4.4"},
		DoT:   []string{"8.8.8.8#dns.google", "8.8.4.4#dns.google"},
	},
	{
		ID:    "quad9",
		Name:  "Quad9",
		Plain: []string{"9.9.9.9", "149.112.112.112"},
		DoT:   []string{"9.9.9.9#dns.quad9.net", "149.112.112.112#dns.quad9.net"},
	},
	{
		ID:    "adguard",
		Name:  "AdGuard DNS",
		Plain: []string{"94.140.14.14", "94.140.15.15"},
		DoT:   []string{"94.140.14.14#dns.adguard-dns.com", "94.140.15.15#dns.adguard-dns.com"},
	},
	{
		ID:    "yandex",
		Name:  "Яндекс.DNS",
		Plain: []string{"77.88.8.8", "77.88.8.1"},
		DoT:   []string{"77.88.8.8#common.dot.dns.yandex.net", "77.88.8.1#common.dot.dns.yandex.net"},
	},
}

// Settings — глобальные настройки DNS.
type Settings struct {
	Mode    Mode     `json:"mode"` // system | managed
	Servers []Server `json:"servers"`
}

// Default возвращает настройки по умолчанию (не управлять).
func Default() Settings {
	return Settings{Mode: ModeSystem}
}

// Validate проверяет и нормализует настройки DNS.
func (s *Settings) Validate() error {
	switch s.Mode {
	case ModeSystem, ModeManaged:
	case "manual", "dot": // совместимость со старым форматом
		s.Mode = ModeManaged
	case "":
		s.Mode = ModeSystem
	default:
		return fmt.Errorf("режим DNS должен быть system или managed")
	}
	seen := map[string]bool{}
	for i := range s.Servers {
		if err := s.Servers[i].validate(); err != nil {
			return err
		}
		if seen[s.Servers[i].ID] {
			return fmt.Errorf("повторяющийся идентификатор сервера %q", s.Servers[i].ID)
		}
		seen[s.Servers[i].ID] = true
	}
	if s.Mode == ModeManaged && len(s.Servers) == 0 {
		return fmt.Errorf("добавьте хотя бы один DNS-сервер")
	}
	return nil
}

func (sv *Server) validate() error {
	if sv.ID == "" {
		sv.ID = NewID()
	}
	switch sv.Type {
	case TypePlain, TypeDoT:
	case "":
		sv.Type = TypePlain
	default:
		return fmt.Errorf("тип сервера должен быть plain или dot")
	}
	if net.ParseIP(sv.Address) == nil {
		return fmt.Errorf("адрес DNS-сервера должен быть IP-адресом, получено %q", sv.Address)
	}
	switch {
	case sv.Port == 0 && sv.Type == TypeDoT:
		sv.Port = 853
	case sv.Port == 0:
		sv.Port = 53
	case sv.Port < 1 || sv.Port > 65535:
		return fmt.Errorf("порт должен быть в диапазоне 1–65535")
	}
	if sv.Type == TypeDoT {
		if sv.FQDN == "" {
			sv.FQDN = sv.Address
		}
		if strings.ContainsAny(sv.FQDN, " /\t\n") {
			return fmt.Errorf("некорректное имя TLS %q", sv.FQDN)
		}
	}
	if sv.Interface != "" && !ifaceNameRe.MatchString(sv.Interface) {
		return fmt.Errorf("недопустимое имя интерфейса %q", sv.Interface)
	}
	if sv.Domain != "" {
		sv.Domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(sv.Domain)), ".")
		if strings.ContainsAny(sv.Domain, " /\t\n:") {
			return fmt.Errorf("некорректный домен %q", sv.Domain)
		}
	}
	return nil
}

// Addr возвращает адрес сервера с портом.
func (sv *Server) Addr() string {
	port := sv.Port
	if port == 0 {
		port = 53
		if sv.Type == TypeDoT {
			port = 853
		}
	}
	return net.JoinHostPort(sv.Address, strconv.Itoa(port))
}

// Matches сообщает, подходит ли сервер для имени запроса.
func (sv *Server) Matches(qname string) bool {
	if sv.Domain == "" {
		return true
	}
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	d := strings.TrimPrefix(strings.ToLower(sv.Domain), ".")
	return q == d || strings.HasSuffix(q, "."+d)
}

var ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// ApplyResolvConf записывает /etc/resolv.conf по режиму. Перед первым
// изменением сохраняется резервная копия (для режима system).
func ApplyResolvConf(mode Mode, servers []Server, backupPath string) error {
	switch mode {
	case ModeSystem:
		// Возвращаем содержимое, сохранённое до вмешательства.
		if data, err := os.ReadFile(backupPath); err == nil {
			return os.WriteFile(ResolvConf, data, 0644)
		}
		return nil
	case ModeManaged:
		// Резолвер слушает локально: все запросы идут через форвардер.
		return writeResolvConf([]string{"127.0.0.1"}, backupPath)
	}
	return nil
}

func writeResolvConf(nameservers []string, backupPath string) error {
	// Резервная копия — один раз, до первого вмешательства.
	if _, err := os.Stat(backupPath); err != nil {
		if data, err := os.ReadFile(ResolvConf); err == nil {
			_ = os.WriteFile(backupPath, data, 0644)
		}
	}
	var b strings.Builder
	b.WriteString("# Управляется netmgr — не редактируйте вручную\n")
	for _, ns := range nameservers {
		fmt.Fprintf(&b, "nameserver %s\n", strings.TrimSpace(ns))
	}
	return os.WriteFile(ResolvConf, []byte(b.String()), 0644)
}

// ResolvConfContent возвращает текущее содержимое resolv.conf.
func ResolvConfContent() string {
	data, err := os.ReadFile(ResolvConf)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// FindProvider возвращает провайдера по идентификатору.
func FindProvider(id string) (Provider, bool) {
	for _, p := range Catalog {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// NewID создаёт идентификатор сервера.
func NewID() string {
	return fmt.Sprintf("dns-%d", time.Now().UnixNano()%1_000_000_000)
}
