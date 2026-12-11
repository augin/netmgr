package firewall

import (
	"fmt"
	"net"
	"os"
	"os/exec"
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

// privateNetSet — служебные сети для режима NAT «Интернет»:
// трафик до них маскарадом не проходит.
const privateNetSet = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, " +
	"169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, " +
	"198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }"

// vpnLANPrivateSet — частные сети, доступ в которые закрыт клиентам
// серверов VPN без выбранных сегментов. Адреса fake-ip firc
// (198.18.0.0/15) сюда не входят: маршрутизация по доменам работает
// и для клиентов VPN.
const vpnLANPrivateSet = "{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, " +
	"169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }"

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
	// Выход: трафик внутренних адресов и сетей подставляет свой адрес.
	// Правила идут раньше маскарада — своё правило важнее общего.
	egressOif := ""
	if len(st.NATInterfaces) > 0 {
		egressOif = oifExpr(st.NATInterfaces) + " "
	}
	for _, e := range st.Egress {
		if !e.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\t\tip saddr %s %ssnat to %s comment \"netmgr:egress:%s\"\n",
			e.Source, egressOif, e.Address, e.ID)
	}
	if st.NATEnabled && len(st.NATInterfaces) > 0 {
		fmt.Fprintf(&b, "\t\t%s masquerade comment \"netmgr:nat\"\n", oifExpr(st.NATInterfaces))
	}
	// NAT для клиентов серверов VPN (включается на сервере VPN).
	for _, subnet := range st.VPNNAT {
		fmt.Fprintf(&b, "\t\tip saddr %s masquerade comment \"netmgr:nat-vpn\"\n", subnet)
	}
	for _, subnet := range st.VPNNATInternet {
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr != %s masquerade comment \"netmgr:nat-vpn-net\"\n",
			subnet, privateNetSet)
	}
	b.WriteString("\t}\n")

	// Проброс портов: DNAT на входе.
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	// Маршрутизация по доменам для клиентов VPN: их DNS уходит в
	// прокси firc, домены получают адреса из его пула.
	for _, iface := range st.VPNDNSIfaces {
		fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { udp, tcp } th dport 53 redirect to :3553 comment \"netmgr:vpn-dns\"\n",
			iface)
	}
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
	// DNS клиентов VPN доходит до роутера: 53 — его собственный
	// резолвер и перехват firc, 3553 — прокси firc после перехвата.
	// Без этих разрешений запросы гибнут в INPUT и домены из групп
	// firc не работают. После правил пользователя — его запрет важнее.
	for _, v := range st.VPNServers {
		fmt.Fprintf(&b, "\t\tiifname %q meta l4proto { udp, tcp } th dport { 53, 3553 } accept comment \"netmgr:vpn-dns\"\n",
			v.Iface)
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
	// Доступ клиентов серверов VPN к сегментам LAN (после правил
	// пользователя — явный запрет администратора имеет приоритет).
	for _, l := range st.VPNLAN {
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s accept comment \"netmgr:vpn-lan\"\n",
			l.Iface, l.Subnet)
	}
	// Собственные подсети туннелей открыты всегда: клиенты видят
	// друг друга и адрес сервера. В остальные частные сети доступ
	// закрыт — «Доступ в LAN» выбирает, что именно открыто.
	for _, v := range st.VPNServers {
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s accept comment \"netmgr:vpn-lan-own\"\n",
			v.Iface, v.Subnet)
	}
	for _, v := range st.VPNServers {
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s drop comment \"netmgr:vpn-lan-deny\"\n",
			v.Iface, vpnLANPrivateSet)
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
// пропущено (некорректные значения не проходят валидацию заранее).
func renderFilterRule(r FilterRule) string {
	var parts []string

	ifaceExpr := "iifname"
	if r.Direction == DirOutput {
		ifaceExpr = "oifname"
	}
	if r.Interface != "" {
		parts = append(parts, fmt.Sprintf("%s %q", ifaceExpr, r.Interface))
	}

	// Адреса источника и назначения.
	family := addressMatchFamily(r)
	if expr := addrExpr(family, "saddr", r.SrcType, r.SrcIP, r.SrcMask); expr != "" {
		parts = append(parts, expr)
	}
	if expr := addrExpr(family, "daddr", r.DstType, r.DstIP, r.DstMask); expr != "" {
		parts = append(parts, expr)
	}

	// Протокол и его параметры.
	switch r.Protocol {
	case ProtoTCP, ProtoUDP:
		// Пустой оператор порта означает «Любой».
		srcOp, dstOp := r.SrcPortOp, r.DstPortOp
		if srcOp == "" {
			srcOp = PortAny
		}
		if dstOp == "" {
			dstOp = PortAny
		}
		if srcOp != PortAny {
			if expr, ok := portExpr(r.Protocol+" sport", srcOp, r.SrcPortFrom, r.SrcPortTo); ok {
				parts = append(parts, expr)
			}
		}
		if dstOp != PortAny {
			if expr, ok := portExpr(r.Protocol+" dport", dstOp, r.DstPortFrom, r.DstPortTo); ok {
				parts = append(parts, expr)
			}
		}
		if srcOp == PortAny && dstOp == PortAny {
			// Голый `tcp`/`udp` без payload-выражения — синтаксическая
			// ошибка nft, используется meta l4proto.
			parts = append(parts, "meta l4proto "+r.Protocol)
		}
	case ProtoICMP:
		parts = append(parts, icmpExpr("icmp", r)...)
	case ProtoICMPv6:
		parts = append(parts, icmpExpr("icmpv6", r)...)
	case ProtoESP:
		parts = append(parts, "meta l4proto esp")
	case ProtoGRE:
		parts = append(parts, "meta l4proto gre")
	case ProtoIPIP:
		parts = append(parts, "meta l4proto ipip")
	case ProtoCustom:
		parts = append(parts, fmt.Sprintf("meta l4proto %d", r.ProtocolCode))
	}

	return fmt.Sprintf("\t\t%s %s comment \"netmgr:rule:%s\"\n",
		strings.Join(parts, " "), r.Action, r.ID)
}

// addressMatchFamily определяет семейство для выражений адресов.
func addressMatchFamily(r FilterRule) string {
	for _, ip := range []string{r.SrcIP, r.DstIP} {
		if ip == "" {
			continue
		}
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
			return "ip6"
		}
	}
	return "ip"
}

// addrExpr формирует выражение адреса: `ip saddr 192.0.2.0/24`.
func addrExpr(family, field, kind, ip, mask string) string {
	switch kind {
	case AddrHost:
		return fmt.Sprintf("%s %s %s", family, field, ip)
	case AddrSubnet:
		cidr, _, err := subnetCIDR(ip, mask)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("%s %s %s", family, field, cidr)
	default:
		return ""
	}
}

// portExpr формирует выражение порта по оператору: `tcp dport 22`,
// `tcp dport 1-1023`, `tcp dport { 80, 443 }`-подобные диапазоны.
func portExpr(field, op string, from, to int) (string, bool) {
	rng, err := portRange(op, from, to)
	if err != nil {
		return "", false
	}
	if rng.From == rng.To {
		return fmt.Sprintf("%s %d", field, rng.From), true
	}
	return fmt.Sprintf("%s %d-%d", field, rng.From, rng.To), true
}

// icmpExpr формирует выражение ICMP с типом и кодом.
func icmpExpr(proto string, r FilterRule) []string {
	var out []string
	switch r.ICMPType {
	case ICMPNone:
		out = append(out, fmt.Sprintf("meta l4proto %s", proto))
	case ICMPManual:
		out = append(out, fmt.Sprintf("%s type %d", proto, r.ICMPTypeCode))
	case ICMPEchoRequest, ICMPEchoReply:
		out = append(out, fmt.Sprintf("%s type %s", proto, r.ICMPType))
	case ICMPNeighSolicit:
		out = append(out, fmt.Sprintf("%s type nd-neighbor-solicit", proto))
	case ICMPNeighAdvert:
		out = append(out, fmt.Sprintf("%s type nd-neighbor-advert", proto))
	case ICMPRouterSolicit:
		out = append(out, fmt.Sprintf("%s type nd-router-solicit", proto))
	case ICMPRouterAdvert:
		out = append(out, fmt.Sprintf("%s type nd-router-advert", proto))
	}
	if r.ICMPCode != nil {
		out = append(out, fmt.Sprintf("%s code %d", proto, *r.ICMPCode))
	}
	return out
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
	if err := ValidateNAT(s.NATEnabled, s.NATInterfaces); err != nil {
		return err
	}
	for _, subnet := range s.VPNNAT {
		if _, _, err := net.ParseCIDR(subnet); err != nil {
			return fmt.Errorf("некорректная подсеть NAT VPN: %q", subnet)
		}
	}
	for _, subnet := range s.VPNNATInternet {
		if _, _, err := net.ParseCIDR(subnet); err != nil {
			return fmt.Errorf("некорректная подсеть NAT VPN (интернет): %q", subnet)
		}
	}
	for _, l := range s.VPNLAN {
		if !ifNameRe.MatchString(l.Iface) {
			return fmt.Errorf("недопустимое имя интерфейса VPN: %q", l.Iface)
		}
		if _, _, err := net.ParseCIDR(l.Subnet); err != nil {
			return fmt.Errorf("некорректная подсеть доступа LAN: %q", l.Subnet)
		}
	}
	return nil
}
