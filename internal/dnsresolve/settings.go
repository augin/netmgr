// Package dnsresolve: глобальные DNS-настройки и локальный форвардер
// с шифрованием (DoT — DNS over TLS, RFC 7858).
package dnsresolve

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Режимы работы DNS.
const (
	ModeSystem = "system" // не управлять (как в системе)
	ModeManual = "manual" // обычные DNS-серверы
	ModeDoT    = "dot"    // DNS-over-TLS
)

// Mode — режим работы DNS.
type Mode = string

// ResolvConf — файл резолвера системы.
const ResolvConf = "/etc/resolv.conf"

// Provider — набор DNS-серверов провайдера (как в Keenetic).
type Provider struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Manual []string `json:"manual"`
	DoT    []string `json:"dot"`
}

// Catalog — предустановленные провайдеры.
var Catalog = []Provider{
	{
		ID:     "cloudflare",
		Name:   "Cloudflare (1.1.1.1)",
		Manual: []string{"1.1.1.1", "1.0.0.1"},
		DoT:    []string{"1.1.1.1@853#cloudflare-dns.com", "1.0.0.1@853#cloudflare-dns.com"},
	},
	{
		ID:     "google",
		Name:   "Google (8.8.8.8)",
		Manual: []string{"8.8.8.8", "8.8.4.4"},
		DoT:    []string{"8.8.8.8@853#dns.google", "8.8.4.4@853#dns.google"},
	},
	{
		ID:     "quad9",
		Name:   "Quad9 (9.9.9.9)",
		Manual: []string{"9.9.9.9", "149.112.112.112"},
		DoT:    []string{"9.9.9.9@853#dns.quad9.net", "149.112.112.112@853#dns.quad9.net"},
	},
	{
		ID:     "adguard",
		Name:   "AdGuard DNS (94.140.14.14)",
		Manual: []string{"94.140.14.14", "94.140.15.15"},
		DoT:    []string{"94.140.14.14@853#dns.adguard-dns.com", "94.140.15.15@853#dns.adguard-dns.com"},
	},
	{
		ID:     "yandex",
		Name:   "Яндекс.DNS (77.88.8.8)",
		Manual: []string{"77.88.8.8", "77.88.8.1"},
		DoT:    []string{"77.88.8.8@853#common.dot.dns.yandex.net", "77.88.8.1@853#common.dot.dns.yandex.net"},
	},
}

// Settings — глобальные настройки DNS.
type Settings struct {
	Mode    Mode     `json:"mode"`    // system | manual | dot
	Servers []string `json:"servers"` // IP (manual) или спецификации DoT
}

// Default возвращает настройки по умолчанию (не управлять).
func Default() Settings {
	return Settings{Mode: ModeSystem}
}

// Validate проверяет настройки DNS.
func (s *Settings) Validate() error {
	switch s.Mode {
	case ModeSystem, ModeManual, ModeDoT:
	case "":
		s.Mode = ModeSystem
	default:
		return fmt.Errorf("режим DNS должен быть system, manual или dot")
	}
	if s.Mode == ModeSystem {
		return nil
	}
	if len(s.Servers) == 0 {
		return fmt.Errorf("укажите DNS-серверы")
	}
	for _, server := range s.Servers {
		server = strings.TrimSpace(server)
		if server == "" {
			return fmt.Errorf("пустой адрес сервера")
		}
		switch s.Mode {
		case ModeManual:
			if net.ParseIP(server) == nil {
				return fmt.Errorf("DNS-сервер должен быть IP-адресом, получено %q", server)
			}
		case ModeDoT:
			if _, _, _, err := parseDoT(server); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseDoT разбирает спецификацию DoT-сервера: [адрес|имя][:порт][#имя TLS].
// По умолчанию порт 853, имя для проверки сертификата — адрес сервера.
func parseDoT(spec string) (addr, port, sni string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", "", fmt.Errorf("пустая спецификация DoT-сервера")
	}
	sni = ""
	if i := strings.Index(spec, "#"); i >= 0 {
		sni = strings.TrimSpace(spec[i+1:])
		spec = spec[:i]
	}
	port = "853"
	if i := strings.Index(spec, "@"); i >= 0 {
		port = strings.TrimSpace(spec[i+1:])
		spec = spec[:i]
	}
	// Поддержка формы host:port.
	if h, p, e := net.SplitHostPort(spec); e == nil {
		spec, port = h, p
	}
	addr = strings.TrimSpace(spec)
	if addr == "" {
		return "", "", "", fmt.Errorf("некорректная спецификация DoT-сервера")
	}
	if net.ParseIP(addr) == nil && strings.ContainsAny(addr, " /\t") {
		return "", "", "", fmt.Errorf("некорректный адрес DoT-сервера %q", addr)
	}
	if sni == "" {
		sni = addr
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
		return "", "", "", fmt.Errorf("некорректный порт DoT-сервера %q", port)
	}
	return addr, port, sni, nil
}

// ApplyResolvConf записывает /etc/resolv.conf по режиму. Перед первым
// изменением сохраняется резервная копия (для режима system).
func ApplyResolvConf(mode Mode, servers []string, backupPath string) error {
	switch mode {
	case ModeSystem:
		// Возвращаем содержимое, сохранённое до вмешательства.
		if data, err := os.ReadFile(backupPath); err == nil {
			return os.WriteFile(ResolvConf, data, 0644)
		}
		return nil
	case ModeManual:
		return writeResolvConf(servers, backupPath)
	case ModeDoT:
		return writeResolvConf([]string{"127.0.0.1"}, backupPath)
	}
	return nil
}

func writeResolvConf(servers []string, backupPath string) error {
	// Резервная копия — один раз, до первого вмешательства.
	if _, err := os.Stat(backupPath); err != nil {
		if data, err := os.ReadFile(ResolvConf); err == nil {
			_ = os.WriteFile(backupPath, data, 0644)
		}
	}
	var b strings.Builder
	b.WriteString("# Управляется netmgr — не редактируйте вручную\n")
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		// Из спецификации DoT для resolv.conf берётся голый адрес.
		if i := strings.IndexAny(server, "@#"); i >= 0 {
			server = server[:i]
		}
		if h, p, err := net.SplitHostPort(server); err == nil {
			server = h
			_ = p
		}
		fmt.Fprintf(&b, "nameserver %s\n", server)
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
