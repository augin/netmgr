// Package firewall: NAT, проброс портов и правила nftables.
package firewall

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"netmgr/internal/dnsresolve"
	"netmgr/internal/netroute"
)

// PortForward — правило проброса порта (DNAT).
type PortForward struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Enabled      bool      `json:"enabled"`
	Protocol     string    `json:"protocol"`  // tcp | udp
	Interface    string    `json:"interface"` // входящий интерфейс ("" — любой)
	ExternalPort int       `json:"external_port"`
	TargetIP     string    `json:"target_ip"`
	TargetPort   int       `json:"target_port"`
	CreatedAt    time.Time `json:"created_at"`
}

// State — сохраняемое состояние файрвола.
type State struct {
	Forwarding    bool          `json:"forwarding"`
	NATEnabled    bool          `json:"nat_enabled"`
	NATInterfaces []string      `json:"nat_interfaces"`
	PortForwards  []PortForward `json:"port_forwards"`
	// Egress — правила исходящего NAT (раздел «Выход»): трафик
	// внутреннего адреса или сети выходит с подставленного адреса.
	Egress []EgressRule `json:"egress,omitempty"`
	Filter FilterState  `json:"filter"`
	// Статические маршруты (раздел «Маршрутизация и NAT» → «Маршруты»).
	Routes []netroute.Route `json:"routes"`
	// AppliedRoutes — что реально применено в системе (для удаления
	// маршрутов, убранных из списка).
	AppliedRoutes []netroute.Route `json:"applied_routes"`
	// DNS — глобальные настройки DNS (раздел «DNS»).
	DNS dnsresolve.Settings `json:"dns"`
	// VPNNAT — подсети клиентов серверов VPN с включённым NAT:
	// трафик этих подсетей маскарадится независимо от общего NAT.
	VPNNAT []string `json:"vpn_nat,omitempty"`
	// VPNNATInternet — подсети с режимом NAT «Интернет»: маскарад
	// только до публичных адресов (без сетей RFC1918 и служебных).
	VPNNATInternet []string `json:"vpn_nat_internet,omitempty"`
	// VPNLAN — доступ клиентов серверов VPN к сегментам LAN.
	VPNLAN []VPNLANRule `json:"vpn_lan,omitempty"`
	// VPNServers — интерфейсы серверов VPN с их подсетями: клиентам
	// закрыт доступ в частные сети, кроме выбранных сегментов (VPNLAN)
	// и собственной подсети туннеля.
	VPNServers []VPNServerNet `json:"vpn_servers,omitempty"`
	// VPNDNSIfaces — интерфейсы серверов VPN с маршрутизацией по
	// доменам: DNS клиентов этих серверов уходит в прокси firc.
	VPNDNSIfaces []string `json:"vpn_dns_ifaces,omitempty"`
}

// VPNServerNet — интерфейс сервера VPN и его собственная подсеть.
type VPNServerNet struct {
	Iface  string `json:"iface"`
	Subnet string `json:"subnet"`
}

// VPNLANRule — разрешённый трафик клиента сервера VPN в один сегмент LAN.
type VPNLANRule struct {
	Iface  string `json:"iface"`  // интерфейс сервера VPN
	Subnet string `json:"subnet"` // подсеть назначения
}

var ifNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// LoadState читает состояние из файла; отсутствующий файл — пустое состояние.
func LoadState(path string) (*State, error) {
	st := &State{}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return nil, fmt.Errorf("чтение состояния: %w", err)
	}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("разбор состояния %s: %w", path, err)
	}
	st.Filter.normalize()
	return st, nil
}

// SaveState записывает состояние в файл с правами 0600.
// Перед перезаписью создаётся резервная копия: состояние включает
// правила файрвола, маршруты и DNS — их потеря недопустима.
func SaveState(path string, st *State) error {
	if err := os.MkdirAll(dirOf(path), 0755); err != nil {
		return fmt.Errorf("создание каталога состояния: %w", err)
	}
	backupState(path)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("запись состояния: %w", err)
	}
	return os.Rename(tmp, path)
}

// backupState сохраняет копию текущего состояния в каталог backups
// рядом с файлом состояния (последние 20 копий).
func backupState(path string) {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return
	}
	dir := filepath.Join(filepath.Dir(path), "backups")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	name := filepath.Join(dir, "state-"+time.Now().Format("20060102-150405")+".json")
	_ = os.WriteFile(name, data, 0600)

	// Ротация: оставляем 20 последних копий.
	matches, err := filepath.Glob(filepath.Join(dir, "state-*.json"))
	if err != nil || len(matches) <= 20 {
		return
	}
	sort.Strings(matches)
	for _, old := range matches[:len(matches)-20] {
		_ = os.Remove(old)
	}
}

// RestoreState возвращает состояние из резервной копии и записывает
// его в файл состояния (без применения к системе).
func RestoreState(statePath, backupPath string) error {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return fmt.Errorf("чтение резервной копии: %w", err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("разбор резервной копии: %w", err)
	}
	return SaveState(statePath, &st)
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i > 0 {
		return path[:i]
	}
	return "."
}

// Validate проверяет правило проброса порта.
func (p *PortForward) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("не задано имя правила")
	}
	if len(p.Name) > 64 {
		return fmt.Errorf("слишком длинное имя правила")
	}
	switch p.Protocol {
	case "tcp", "udp":
	default:
		return fmt.Errorf("протокол должен быть tcp или udp")
	}
	if p.ExternalPort < 1 || p.ExternalPort > 65535 {
		return fmt.Errorf("внешний порт должен быть в диапазоне 1–65535")
	}
	if p.TargetPort < 1 || p.TargetPort > 65535 {
		return fmt.Errorf("внутренний порт должен быть в диапазоне 1–65535")
	}
	ip := net.ParseIP(p.TargetIP)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("некорректный целевой адрес IPv4: %q", p.TargetIP)
	}
	if p.Interface != "" && !ifNameRe.MatchString(p.Interface) {
		return fmt.Errorf("недопустимое имя интерфейса: %q", p.Interface)
	}
	if strings.ContainsAny(p.Name, "\n\r\"") {
		return fmt.Errorf("имя правила содержит недопустимые символы")
	}
	return nil
}

// CheckConflicts проверяет пересечение правил по протоколу/порту/интерфейсу.
func (s *State) CheckConflicts(p PortForward) error {
	for _, other := range s.PortForwards {
		if other.ID == p.ID || !other.Enabled || !p.Enabled {
			continue
		}
		if other.Protocol == p.Protocol && other.ExternalPort == p.ExternalPort && other.Interface == p.Interface {
			return fmt.Errorf("порт %s/%d уже проброшен правилом «%s»",
				p.Protocol, p.ExternalPort, other.Name)
		}
	}
	return nil
}

// Find возвращает правило по идентификатору.
func (s *State) Find(id string) *PortForward {
	for i := range s.PortForwards {
		if s.PortForwards[i].ID == id {
			return &s.PortForwards[i]
		}
	}
	return nil
}

// Delete удаляет правило; возвращает false, если правило не найдено.
func (s *State) Delete(id string) bool {
	for i := range s.PortForwards {
		if s.PortForwards[i].ID == id {
			s.PortForwards = append(s.PortForwards[:i], s.PortForwards[i+1:]...)
			return true
		}
	}
	return false
}

// ValidateNAT проверяет список интерфейсов для маскарада.
func ValidateNAT(enabled bool, interfaces []string) error {
	for _, name := range interfaces {
		if !ifNameRe.MatchString(name) {
			return fmt.Errorf("недопустимое имя интерфейса: %q", name)
		}
	}
	if enabled && len(interfaces) == 0 {
		return fmt.Errorf("для NAT нужно выбрать хотя бы один интерфейс")
	}
	return nil
}

// NewPortForwardID создаёт идентификатор правила.
func NewPortForwardID() string {
	return fmt.Sprintf("pf-%d", time.Now().UnixNano()%1_000_000_000)
}
