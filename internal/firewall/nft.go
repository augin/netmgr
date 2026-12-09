package firewall

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Engine применяет правила nftables.
// Все правила живут в собственной таблице inet netmgr и не трогают
// чужие правила в системе.
type Engine struct {
	NFTBinary string
	RulesFile string
	Table     string
}

const defaultTable = "netmgr"

// RenderState собирает правила nftables по состоянию.
func RenderState(st *State) string {
	table := defaultTable
	filter := st.Filter
	filter.normalize()

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", table)

	// Маскарад (NAT) для выбранных исходящих интерфейсов.
	b.WriteString("\tchain postrouting {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	if st.NATEnabled && len(st.NATInterfaces) > 0 {
		fmt.Fprintf(&b, "\t\t%s masquerade comment \"netmgr:nat\"\n", oifExpr(st.NATInterfaces))
	}
	b.WriteString("\t}\n")

	// Проброс портов: DNAT на входе.
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, p := range st.PortForwards {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\t\t%s%s dnat ip to %s:%d comment \"netmgr:pf:%s\"\n",
			iifExpr(p.Interface), protoPortExpr(p.Protocol, p.ExternalPort),
			p.TargetIP, p.TargetPort, p.ID)
	}
	b.WriteString("\t}\n")

	// Межсетевой экран: входящий трафик (к самому серверу).
	b.WriteString("\tchain input {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook input priority filter; policy %s;\n", filter.InputPolicy)
	b.WriteString(baseInputRules())
	for _, r := range filter.Rules {
		if !r.Enabled || r.Direction != DirInput {
			continue
		}
		if line := renderFilterRule(r); line != "" {
			b.WriteString(line)
		}
	}
	b.WriteString("\t}\n")

	// Транзитный трафик: проброшенные соединения идут до правил пользователя.
	b.WriteString("\tchain forward {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook forward priority filter; policy %s;\n", filter.ForwardPolicy)
	b.WriteString(baseForwardRules())
	for _, p := range st.PortForwards {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\t\t%sct status dnat ip daddr %s %s accept comment \"netmgr:pf-accept:%s\"\n",
			iifExpr(p.Interface), p.TargetIP,
			protoPortExpr(p.Protocol, p.TargetPort), p.ID)
	}
	for _, r := range filter.Rules {
		if !r.Enabled || r.Direction != DirForward {
			continue
		}
		if line := renderFilterRule(r); line != "" {
			b.WriteString(line)
		}
	}
	b.WriteString("\t}\n")

	// Исходящий трафик.
	b.WriteString("\tchain output {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook output priority filter; policy %s;\n", filter.OutputPolicy)
	b.WriteString(baseOutputRules())
	for _, r := range filter.Rules {
		if !r.Enabled || r.Direction != DirOutput {
			continue
		}
		if line := renderFilterRule(r); line != "" {
			b.WriteString(line)
		}
	}
	b.WriteString("\t}\n")

	b.WriteString("}\n")
	return b.String()
}

// baseInputRules — базовые правила входящего трафика. Они не отключаются:
// без них экран с политикой drop ломает работу самой системы.
func baseInputRules() string {
	var b strings.Builder
	b.WriteString("\t\tct state established,related accept comment \"netmgr:base:stateful\"\n")
	b.WriteString("\t\tct state invalid drop comment \"netmgr:base:invalid\"\n")
	b.WriteString("\t\tiifname \"lo\" accept comment \"netmgr:base:loopback\"\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept comment \"netmgr:base:dhcp-client\"\n")
	b.WriteString("\t\ticmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, " +
		"nd-neighbor-advert, nd-redirect, packet-too-big, time-exceeded, parameter-problem } " +
		"accept comment \"netmgr:base:icmpv6-nd\"\n")
	return b.String()
}

func baseForwardRules() string {
	var b strings.Builder
	b.WriteString("\t\tct state established,related accept comment \"netmgr:base:stateful\"\n")
	b.WriteString("\t\tct state invalid drop comment \"netmgr:base:invalid\"\n")
	return b.String()
}

func baseOutputRules() string {
	var b strings.Builder
	b.WriteString("\t\tct state established,related accept comment \"netmgr:base:stateful\"\n")
	b.WriteString("\t\toifname \"lo\" accept comment \"netmgr:base:loopback\"\n")
	return b.String()
}

// renderFilterRule формирует строку правила; пустая строка — правило
// пропущено (некорректные порты не проходят валидацию заранее).
func renderFilterRule(r FilterRule) string {
	var parts []string

	ifaceExpr := "iifname"
	if r.Direction == DirOutput {
		ifaceExpr = "oifname"
	}
	if r.Interface != "" {
		parts = append(parts, fmt.Sprintf("%s %q", ifaceExpr, r.Interface))
	}

	family := ""
	if r.SrcAddress != "" || r.DstAddress != "" {
		family = "ip"
		if f, err := addressFamily(firstNonEmpty(r.SrcAddress, r.DstAddress)); err == nil && f == "inet6" {
			family = "ip6"
		}
	}
	if r.SrcAddress != "" {
		parts = append(parts, fmt.Sprintf("%s saddr %s", family, r.SrcAddress))
	}
	if r.DstAddress != "" {
		parts = append(parts, fmt.Sprintf("%s daddr %s", family, r.DstAddress))
	}

	switch r.Protocol {
	case "tcp", "udp":
		if r.SrcPort != "" {
			if expr, ok := portMatch(r.Protocol+" sport", r.SrcPort); ok {
				parts = append(parts, expr)
			}
		}
		if r.DstPort != "" {
			if expr, ok := portMatch(r.Protocol+" dport", r.DstPort); ok {
				parts = append(parts, expr)
			}
		}
		if r.SrcPort == "" && r.DstPort == "" {
			parts = append(parts, r.Protocol)
		}
	case "icmp":
		parts = append(parts, "meta l4proto icmp")
	case "icmpv6":
		parts = append(parts, "meta l4proto icmpv6")
	}

	return fmt.Sprintf("\t\t%s %s comment \"netmgr:rule:%s\"\n",
		strings.Join(parts, " "), r.Action, r.ID)
}

// portMatch формирует выражение порта: `dport 80` или `dport { 80, 443, 8000-8010 }`.
func portMatch(field, spec string) (string, bool) {
	ports, err := ParsePorts(spec)
	if err != nil || len(ports) == 0 {
		return "", false
	}
	if len(ports) == 1 && ports[0].From == ports[0].To {
		return fmt.Sprintf("%s %d", field, ports[0].From), true
	}
	items := make([]string, 0, len(ports))
	for _, p := range ports {
		if p.From == p.To {
			items = append(items, strconv.Itoa(p.From))
		} else {
			items = append(items, fmt.Sprintf("%d-%d", p.From, p.To))
		}
	}
	return fmt.Sprintf("%s { %s }", field, strings.Join(items, ", ")), true
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func oifExpr(ifaces []string) string {
	if len(ifaces) == 1 {
		return fmt.Sprintf("oifname %q", ifaces[0])
	}
	quoted := make([]string, len(ifaces))
	for i, name := range ifaces {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	return "oifname { " + strings.Join(quoted, ", ") + " }"
}

func iifExpr(iface string) string {
	if iface == "" {
		return ""
	}
	return fmt.Sprintf("iifname %q ", iface)
}

func protoPortExpr(proto string, port int) string {
	return fmt.Sprintf("%s dport %d", proto, port)
}

// Apply атомарно подменяет таблицу netmgr новым набором правил.
func (e *Engine) Apply(st *State) (string, error) {
	if err := st.NATEnabledCheck(); err != nil {
		return "", err
	}
	nft := e.nftBinary()
	// Убеждаемся, что таблица существует (ошибка «File exists» допустима).
	ensure := exec.Command(nft, "add", "table", "inet", e.table())
	_ = ensure.Run()

	rules := RenderState(st)
	// Полная подмена: delete + add в одной транзакции.
	payload := fmt.Sprintf("delete table inet %s\n%s", e.table(), rules)
	if e.RulesFile != "" {
		if err := os.WriteFile(e.RulesFile, []byte(payload), 0600); err != nil {
			return "", fmt.Errorf("запись файла правил: %w", err)
		}
	}

	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("применение правил nftables: %w: %s",
			err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Check проверяет правила без применения (nft -c).
func (e *Engine) Check(st *State) (string, error) {
	nft := e.nftBinary()
	payload := RenderState(st)
	cmd := exec.Command(nft, "--check", "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Dump возвращает текущие правила таблицы (для страницы «Состояние»).
func (e *Engine) Dump() (string, error) {
	nft := e.nftBinary()
	cmd := exec.Command(nft, "list", "table", "inet", e.table())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("чтение таблицы inet %s: %w: %s",
			e.table(), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (e *Engine) nftBinary() string {
	if e.NFTBinary != "" {
		if p, err := exec.LookPath(e.NFTBinary); err == nil {
			return p
		}
		return e.NFTBinary
	}
	for _, candidate := range []string{"nft", "/usr/sbin/nft", "/sbin/nft"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return "nft"
}

func (e *Engine) table() string {
	if e.Table == "" {
		return defaultTable
	}
	return e.Table
}

// NATEnabledCheck — валидация состояния перед применением.
func (s *State) NATEnabledCheck() error {
	return ValidateNAT(s.NATEnabled, s.NATInterfaces)
}
