// Package netif: разбор и изменение /etc/network/interfaces,
// состояние интерфейсов и применение конфигурации.
package netif

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Option — строка опции внутри stanzа (с отступом).
type Option struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Stanza — блок `iface NAME FAMILY METHOD` с его опциями.
type Stanza struct {
	Name         string
	Family       string
	Method       string
	Auto         bool // auto NAME
	AllowHotplug bool // allow-hotplug NAME
	Options      []Option
}

// IfaceConfig — представление stanzа для API/интерфейса.
type IfaceConfig struct {
	Name           string         `json:"name"`
	Family         string         `json:"family"`
	Method         string         `json:"method"`
	Auto           bool           `json:"auto"`
	AllowHotplug   bool           `json:"allow_hotplug"`
	Address        string         `json:"address"`
	Gateway        string         `json:"gateway"`
	DNS            []string       `json:"dns"`
	Extra          []Option       `json:"extra"`
	ExtraAddresses []ExtraAddress `json:"extra_addresses"`
}

// ExtraAddress — дополнительный IP-адрес интерфейса.
// В файле interfaces(5) хранится командами up/down `ip addr add|del`,
// шлюз — парой команд `ip route replace|del` на сеть этого адреса.
type ExtraAddress struct {
	Address string `json:"address"` // IP/префикс, например 10.0.0.5/24
	Gateway string `json:"gateway"` // шлюз сети адреса (необязательно)
	Comment string `json:"comment"` // комментарий
}

// node — элемент файла: либо stanz, либо пачка «чужих» строк
// (комментарии, пустые строки, source и прочие директивы).
type node struct {
	raw    []string
	stanza *Stanza
}

// File — разобранный файл /etc/network/interfaces. При изменении
// stanzов неуправляемые строки сохраняются в исходном виде.
type File struct {
	nodes []node
}

var (
	ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
	optionKeyRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	ipv4Re      = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

	// Шаблоны команд up/down для дополнительных адресов (iproute2).
	reAddrAdd  = regexp.MustCompile(`^ip addr add (\S+) dev (\S+)(?:\s+#\s?(.*))?$`)
	reAddrDel  = regexp.MustCompile(`^ip addr del (\S+) dev \S+(?:\s+#.*)?$`)
	reRouteAdd = regexp.MustCompile(`^ip route replace (\S+) via (\S+) dev \S+(?:\s+#.*)?$`)
	reRouteDel = regexp.MustCompile(`^ip route del (\S+) via \S+ dev \S+(?:\s+#.*)?$`)
)

// Parse разбирает содержимое файла interfaces(5).
func Parse(data []byte) (*File, error) {
	lines := splitLines(data)

	// Первый проход: заголовки iface и принадлежащие им опции.
	type meta struct {
		stanza *Stanza
	}
	var metas []*meta
	owner := make([]int, len(lines)) // номер строки -> индекс metas, -1 если нет
	for i := range owner {
		owner[i] = -1
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || isIndented(line) {
			continue
		}
		fields := strings.Fields(trimmed)
		if fields[0] != "iface" {
			continue
		}
		if len(fields) < 4 {
			return nil, fmt.Errorf("строка %d: некорректная директива iface: %q", i+1, line)
		}
		s := &Stanza{Name: fields[1], Family: fields[2], Method: fields[3]}
		metas = append(metas, &meta{stanza: s})
		owner[i] = len(metas) - 1
		// Собираем опции до следующего заголовка/директивы верхнего уровня.
		for j := i + 1; j < len(lines); j++ {
			next := strings.TrimSpace(lines[j])
			if next == "" || strings.HasPrefix(next, "#") {
				continue
			}
			if !isIndented(lines[j]) {
				break
			}
			key, value := splitOption(next)
			if key == "" {
				continue
			}
			s.Options = append(s.Options, Option{Key: key, Value: value})
			owner[j] = len(metas) - 1
		}
	}

	byName := make(map[string][]*Stanza)
	for _, m := range metas {
		byName[m.stanza.Name] = append(byName[m.stanza.Name], m.stanza)
	}

	// Второй проход: раскладываем строки по узлам дерева.
	f := &File{}
	raw := []string{}
	flushRaw := func() {
		if len(raw) > 0 {
			f.nodes = append(f.nodes, node{raw: raw})
			raw = nil
		}
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case owner[i] >= 0:
			if metas[owner[i]].stanza != nil && isIfaceHeader(trimmed) {
				flushRaw()
				f.nodes = append(f.nodes, node{stanza: metas[owner[i]].stanza})
				metas[owner[i]].stanza = nil // заголовок встретился ровно один раз
			}
			// Строки опций уже перенесены в stanz на первом проходе.
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			raw = append(raw, line)
		case isDirective(trimmed, "auto") || isDirective(trimmed, "allow-hotplug"):
			kind := strings.Fields(trimmed)[0]
			var orphan []string
			for _, name := range strings.Fields(trimmed)[1:] {
				list := byName[name]
				if len(list) == 0 {
					orphan = append(orphan, name)
					continue
				}
				for _, s := range list {
					if kind == "auto" {
						s.Auto = true
					} else {
						s.AllowHotplug = true
					}
				}
			}
			// Имена без описания в этом файле сохраняем как есть.
			if len(orphan) > 0 {
				raw = append(raw, kind+" "+strings.Join(orphan, " "))
			}
		default:
			raw = append(raw, line)
		}
	}
	flushRaw()
	return f, nil
}

func splitLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}

func isIndented(line string) bool {
	return line != "" && (line[0] == ' ' || line[0] == '\t')
}

func isIfaceHeader(trimmed string) bool {
	return strings.HasPrefix(trimmed, "iface ") || trimmed == "iface"
}

func isDirective(trimmed, kind string) bool {
	return strings.HasPrefix(trimmed, kind+" ")
}

func splitOption(line string) (key, value string) {
	line = strings.TrimSpace(line)
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return line, ""
	}
	return line[:idx], strings.TrimSpace(line[idx+1:])
}

// Render собирает файл обратно в текст.
func (f *File) Render() []byte {
	var b strings.Builder
	for _, n := range f.nodes {
		if n.stanza == nil {
			for _, l := range n.raw {
				b.WriteString(strings.TrimRight(l, " \t"))
				b.WriteString("\n")
			}
			continue
		}
		s := n.stanza
		if s.Auto {
			b.WriteString("auto " + s.Name + "\n")
		}
		if s.AllowHotplug {
			b.WriteString("allow-hotplug " + s.Name + "\n")
		}
		b.WriteString("iface " + s.Name + " " + s.Family + " " + s.Method + "\n")
		for _, o := range s.Options {
			if o.Value == "" {
				b.WriteString("\t" + o.Key + "\n")
			} else {
				b.WriteString("\t" + o.Key + " " + o.Value + "\n")
			}
		}
	}
	return []byte(b.String())
}

// List возвращает все stanzы файла.
func (f *File) List() []*Stanza {
	var out []*Stanza
	for i := range f.nodes {
		if f.nodes[i].stanza != nil {
			out = append(out, f.nodes[i].stanza)
		}
	}
	return out
}

// Get возвращает stanz по имени и семейству протоколов.
func (f *File) Get(name, family string) *Stanza {
	if family == "" {
		family = "inet"
	}
	for _, s := range f.List() {
		if s.Name == name && s.Family == family {
			return s
		}
	}
	return nil
}

// Set добавляет или заменяет stanz по конфигурации.
// Пустой метод настройки не является ошибкой: он подбирается автоматически.
func (f *File) Set(cfg IfaceConfig) error {
	f.ResolveMethod(&cfg)
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if cfg.Family == "" {
		cfg.Family = "inet"
	}
	s := configToStanza(cfg)
	for i := range f.nodes {
		n := &f.nodes[i]
		if n.stanza != nil && n.stanza.Name == s.Name && n.stanza.Family == s.Family {
			n.stanza = s
			f.purgeDirectives(s.Name, s.Auto || s.AllowHotplug)
			return nil
		}
	}
	f.nodes = append(f.nodes, node{stanza: s})
	f.purgeDirectives(s.Name, true)
	return nil
}

// Delete удаляет stanz; возвращает true, если stanz существовал.
func (f *File) Delete(name, family string) bool {
	if family == "" {
		family = "inet"
	}
	found := false
	nodes := make([]node, 0, len(f.nodes))
	for _, n := range f.nodes {
		if n.stanza != nil && n.stanza.Name == name && n.stanza.Family == family {
			found = true
			continue
		}
		nodes = append(nodes, n)
	}
	f.nodes = nodes
	if found {
		f.purgeDirectives(name, false)
	}
	return found
}

// purgeDirectives убирает «висячие» директивы auto/allow-hotplug для имени,
// которое описано (или удалено) явно. При keep=true из составных директив
// вырезается только это имя, при keep=false директива удаляется целиком.
func (f *File) purgeDirectives(name string, keep bool) {
	for i := range f.nodes {
		n := &f.nodes[i]
		if n.stanza != nil {
			continue
		}
		out := make([]string, 0, len(n.raw))
		for _, line := range n.raw {
			trimmed := strings.TrimSpace(line)
			fields := strings.Fields(trimmed)
			if len(fields) < 2 || (fields[0] != "auto" && fields[0] != "allow-hotplug") {
				out = append(out, line)
				continue
			}
			names := make([]string, 0, len(fields)-1)
			matched := false
			for _, candidate := range fields[1:] {
				if candidate == name {
					matched = true
					continue
				}
				names = append(names, candidate)
			}
			if !matched {
				out = append(out, line)
				continue
			}
			if keep && len(names) > 0 {
				out = append(out, fields[0]+" "+strings.Join(names, " "))
			}
		}
		n.raw = out
	}
}

// ToConfig преобразует stanz в модель API.
func ToConfig(s *Stanza) IfaceConfig {
	cfg := IfaceConfig{
		Name:         s.Name,
		Family:       s.Family,
		Method:       s.Method,
		Auto:         s.Auto,
		AllowHotplug: s.AllowHotplug,
	}
	netmask := ""
	for _, o := range s.Options {
		switch o.Key {
		case "address":
			cfg.Address = o.Value
		case "netmask":
			netmask = o.Value
		case "gateway":
			cfg.Gateway = o.Value
		case "dns-nameservers":
			cfg.DNS = strings.Fields(o.Value)
		default:
			cfg.Extra = append(cfg.Extra, o)
		}
	}
	// Команды up/down для дополнительных адресов переводим в структуру.
	cfg.ExtraAddresses, cfg.Extra = extractExtraAddresses(cfg.Extra)
	if netmask != "" && cfg.Address != "" && !strings.Contains(cfg.Address, "/") {
		if ones := prefixFromNetmask(netmask); ones > 0 {
			cfg.Address = fmt.Sprintf("%s/%d", cfg.Address, ones)
		}
	}
	return cfg
}

func prefixFromNetmask(netmask string) int {
	ip := net.ParseIP(netmask)
	if ip == nil {
		return 0
	}
	m := net.IPMask(ip.To4())
	if m == nil {
		return 0
	}
	ones, bits := m.Size()
	if bits != 32 {
		return 0
	}
	return ones
}

func configToStanza(cfg IfaceConfig) *Stanza {
	s := &Stanza{
		Name:         cfg.Name,
		Family:       cfg.Family,
		Method:       cfg.Method,
		Auto:         cfg.Auto,
		AllowHotplug: cfg.AllowHotplug,
	}
	if cfg.Family == "" {
		s.Family = "inet"
	}
	if cfg.Address != "" {
		s.Options = append(s.Options, Option{Key: "address", Value: cfg.Address})
	}
	if cfg.Gateway != "" {
		s.Options = append(s.Options, Option{Key: "gateway", Value: cfg.Gateway})
	}
	if len(cfg.DNS) > 0 {
		s.Options = append(s.Options, Option{Key: "dns-nameservers", Value: strings.Join(cfg.DNS, " ")})
	}
	s.Options = append(s.Options, cfg.Extra...)
	for _, ea := range cfg.ExtraAddresses {
		s.Options = append(s.Options, ea.options(s.Name)...)
	}
	return s
}

// extractExtraAddresses выделяет из опций команды up/down дополнительных
// адресов и возвращает оставшиеся опции.
func extractExtraAddresses(opts []Option) (extra []ExtraAddress, rest []Option) {
	used := make([]bool, len(opts))

	// Первый проход: up ip addr add <адрес> dev <интерфейс> [# комментарий].
	for i, o := range opts {
		if o.Key != "up" {
			continue
		}
		if m := reAddrAdd.FindStringSubmatch(o.Value); m != nil {
			extra = append(extra, ExtraAddress{
				Address: m[1],
				Comment: strings.TrimSpace(m[3]),
			})
			used[i] = true
		}
	}

	// Второй проход: маршруты (шлюз) и команды удаления.
	for i, o := range opts {
		if used[i] {
			continue
		}
		switch o.Key {
		case "up":
			if m := reRouteAdd.FindStringSubmatch(o.Value); m != nil && attachGateway(extra, m[1], m[2]) {
				used[i] = true
			}
		case "down":
			if m := reAddrDel.FindStringSubmatch(o.Value); m != nil && hasExtraAddress(extra, m[1]) {
				used[i] = true
			} else if m := reRouteDel.FindStringSubmatch(o.Value); m != nil && hasExtraNetwork(extra, m[1]) {
				used[i] = true
			}
		}
	}

	for i, o := range opts {
		if !used[i] {
			rest = append(rest, o)
		}
	}
	return extra, rest
}

// attachGateway привязывает шлюз к дополнительному адресу с указанной сетью.
func attachGateway(extra []ExtraAddress, network, gateway string) bool {
	for i := range extra {
		if networkOf(extra[i].Address) == network {
			extra[i].Gateway = gateway
			return true
		}
	}
	return false
}

func hasExtraAddress(extra []ExtraAddress, address string) bool {
	for _, ea := range extra {
		if ea.Address == address {
			return true
		}
	}
	return false
}

func hasExtraNetwork(extra []ExtraAddress, network string) bool {
	for _, ea := range extra {
		if networkOf(ea.Address) == network {
			return true
		}
	}
	return false
}

// networkOf возвращает сеть адреса в нотации CIDR (10.0.0.5/24 → 10.0.0.0/24).
func networkOf(address string) string {
	_, ipnet, err := net.ParseCIDR(address)
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// options формирует строки up/down для дополнительного адреса.
func (e ExtraAddress) options(iface string) []Option {
	add := "ip addr add " + e.Address + " dev " + iface
	if c := strings.TrimSpace(e.Comment); c != "" {
		add += " # " + c
	}
	out := []Option{
		{Key: "up", Value: add},
		{Key: "down", Value: "ip addr del " + e.Address + " dev " + iface},
	}
	if e.Gateway != "" {
		if netw := networkOf(e.Address); netw != "" {
			out = append(out,
				Option{Key: "up", Value: fmt.Sprintf("ip route replace %s via %s dev %s", netw, e.Gateway, iface)},
				Option{Key: "down", Value: fmt.Sprintf("ip route del %s via %s dev %s", netw, e.Gateway, iface)},
			)
		}
	}
	return out
}

// DeriveMethod подбирает метод настройки, когда он не задан явно.
// Метод — деталь формата interfaces(5), поле не является обязательным:
// адрес есть — static, адреса нет — dhcp.
func DeriveMethod(cfg *IfaceConfig) {
	if cfg.Method != "" {
		return
	}
	if cfg.Address != "" {
		cfg.Method = "static"
		return
	}
	cfg.Method = "dhcp"
}

// ResolveMethod заполняет пустой метод настройки: сначала прежним
// значением из файла (если интерфейс уже описан), иначе подбором.
func (f *File) ResolveMethod(cfg *IfaceConfig) {
	if cfg.Method != "" {
		return
	}
	if old := f.Get(cfg.Name, cfg.Family); old != nil && old.Method != "" {
		cfg.Method = old.Method
		return
	}
	DeriveMethod(cfg)
}

// ValidateConfig проверяет конфигурацию интерфейса перед записью.
func ValidateConfig(cfg IfaceConfig) error {
	if !ifaceNameRe.MatchString(cfg.Name) {
		return fmt.Errorf("недопустимое имя интерфейса: %q", cfg.Name)
	}
	family := cfg.Family
	if family == "" {
		family = "inet"
	}
	if family != "inet" && family != "inet6" {
		return fmt.Errorf("недопустимое семейство протоколов: %q", cfg.Family)
	}
	switch cfg.Method {
	case "static", "dhcp", "manual", "loopback", "ppp":
	default:
		return fmt.Errorf("недопустимый метод настройки: %q", cfg.Method)
	}
	if cfg.Method == "static" && cfg.Address == "" {
		return fmt.Errorf("для метода static нужно указать адрес")
	}
	if cfg.Address != "" {
		if _, _, err := net.ParseCIDR(cfg.Address); err != nil && net.ParseIP(cfg.Address) == nil {
			return fmt.Errorf("некорректный адрес: %q", cfg.Address)
		}
		host := strings.Split(cfg.Address, "/")[0]
		if family == "inet" && strings.Contains(host, ":") {
			return fmt.Errorf("адрес IPv6 не подходит для семейства inet")
		}
		if family == "inet6" && ipv4Re.MatchString(host) {
			return fmt.Errorf("адрес IPv4 не подходит для семейства inet6")
		}
	}
	if cfg.Gateway != "" {
		ip := net.ParseIP(cfg.Gateway)
		if ip == nil {
			return fmt.Errorf("некорректный шлюз: %q", cfg.Gateway)
		}
		if family == "inet" && ip.To4() == nil {
			return fmt.Errorf("шлюз должен быть адресом IPv4")
		}
		if family == "inet6" && ip.To4() != nil {
			return fmt.Errorf("шлюз должен быть адресом IPv6")
		}
	}
	for _, dns := range cfg.DNS {
		if net.ParseIP(dns) == nil {
			return fmt.Errorf("некорректный DNS-сервер: %q", dns)
		}
	}
	for _, o := range cfg.Extra {
		if !optionKeyRe.MatchString(o.Key) {
			return fmt.Errorf("недопустимое имя опции: %q", o.Key)
		}
		if strings.ContainsAny(o.Value, "\n\r") {
			return fmt.Errorf("значение опции %q содержит перевод строки", o.Key)
		}
	}

	// Дополнительные IP-адреса.
	seenAddrs := map[string]bool{}
	if cfg.Address != "" {
		seenAddrs[cfg.Address] = true
	}
	for _, ea := range cfg.ExtraAddresses {
		ip, _, err := net.ParseCIDR(ea.Address)
		if err != nil {
			return fmt.Errorf("дополнительный адрес %q должен быть в формате IP/префикс, например 10.0.0.5/24", ea.Address)
		}
		if seenAddrs[ea.Address] {
			return fmt.Errorf("адрес %q указан дважды", ea.Address)
		}
		seenAddrs[ea.Address] = true
		if ea.Gateway != "" {
			gw := net.ParseIP(ea.Gateway)
			if gw == nil {
				return fmt.Errorf("некорректный шлюз %q у адреса %q", ea.Gateway, ea.Address)
			}
			if (ip.To4() == nil) != (gw.To4() == nil) {
				return fmt.Errorf("шлюз %q должен быть из того же семейства, что и адрес %q", ea.Gateway, ea.Address)
			}
		}
		if len(ea.Comment) > 128 {
			return fmt.Errorf("слишком длинный комментарий у адреса %q (максимум 128 символов)", ea.Address)
		}
		if strings.ContainsAny(ea.Comment, "\n\r") {
			return fmt.Errorf("комментарий у адреса %q содержит перевод строки", ea.Address)
		}
	}
	return nil
}
