package firewall

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Политика цепочки по умолчанию.
const (
	PolicyAccept = "accept"
	PolicyDrop   = "drop"
)

// Направление правила фильтрации.
const (
	DirInput   = "input"
	DirForward = "forward"
	DirOutput  = "output"
)

// Действие правила.
const (
	ActionAccept = "accept"
	ActionDrop   = "drop"
	ActionReject = "reject"
)

// Тип адреса источника/назначения.
const (
	AddrAny    = "any"    // Любой
	AddrSubnet = "subnet" // Подсеть
	AddrHost   = "host"   // IP-адрес
)

// Оператор сравнения порта.
const (
	PortAny   = "any"   // Любой
	PortEq    = "eq"    // Равен
	PortLt    = "lt"    // Меньше, чем
	PortGt    = "gt"    // Больше, чем
	PortRange = "range" // Диапазон
)

// Протоколы правила.
const (
	ProtoAny    = "any"
	ProtoTCP    = "tcp"
	ProtoUDP    = "udp"
	ProtoICMP   = "icmp"
	ProtoICMPv6 = "icmpv6"
	ProtoESP    = "esp"
	ProtoGRE    = "gre"
	ProtoIPIP   = "ipip"
	ProtoCustom = "custom" // Другой (код протокола)
)

// Типы ICMP в нотации Keenetic.
const (
	ICMPNone          = "none" // Не использовать
	ICMPEchoRequest   = "echo-request"
	ICMPEchoReply     = "echo-reply"
	ICMPNeighSolicit  = "nd-ns"
	ICMPNeighAdvert   = "nd-na"
	ICMPRouterSolicit = "router-solicitation"
	ICMPRouterAdvert  = "router-advertisement"
	ICMPManual        = "manual" // Ввести вручную
)

// MaxFilterRules — ограничение числа правил фильтрации.
const MaxFilterRules = 256

// FilterRule — правило межсетевого экрана. Модель повторяет форму создания
// правила в Keenetic: интерфейс, действие, адреса источника/назначения
// (Любой/Подсеть/IP-адрес), протокол с каталогом сервисов, порты с
// операторами сравнения, приоритет и расписание работы.
type FilterRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Direction string `json:"direction"` // input | forward | output
	Action    string `json:"action"`    // accept | drop | reject
	Interface string `json:"interface"` // интерфейс, к которому применяется правило

	// Адрес источника.
	SrcType string `json:"src_type"` // any | subnet | host
	SrcIP   string `json:"src_ip"`
	SrcMask string `json:"src_mask"` // маска подсети: "255.255.255.0" или "24"

	// Адрес назначения.
	DstType string `json:"dst_type"`
	DstIP   string `json:"dst_ip"`
	DstMask string `json:"dst_mask"`

	// Протокол.
	Protocol     string `json:"protocol"` // any|tcp|udp|icmp|icmpv6|esp|gre|ipip|custom
	ProtocolCode int    `json:"protocol_code"`
	ICMPType     string `json:"icmp_type"` // none|echo-request|echo-reply|nd-ns|nd-na|router-solicitation|router-advertisement|manual
	ICMPTypeCode int    `json:"icmp_type_code"`
	ICMPCode     *int   `json:"icmp_code"` // nil — не использовать

	// Порты с операторами сравнения.
	SrcPortOp   string `json:"src_port_op"` // any|eq|lt|gt|range
	SrcPortFrom int    `json:"src_port_from"`
	SrcPortTo   int    `json:"src_port_to"`
	DstPortOp   string `json:"dst_port_op"`
	DstPortFrom int    `json:"dst_port_from"`
	DstPortTo   int    `json:"dst_port_to"`
}

// FilterState — настройки межсетевого экрана.
type FilterState struct {
	InputPolicy   string       `json:"input_policy"`
	ForwardPolicy string       `json:"forward_policy"`
	OutputPolicy  string       `json:"output_policy"`
	Rules         []FilterRule `json:"rules"`
}

// Normalize выставляет настройкам значения по умолчанию (политики
// цепочек), если они не заданы.
func (f *FilterState) Normalize() {
	f.normalize()
}

// normalize выставляет политики по умолчанию.
func (f *FilterState) normalize() {
	if f.InputPolicy == "" {
		f.InputPolicy = PolicyAccept
	}
	if f.ForwardPolicy == "" {
		f.ForwardPolicy = PolicyAccept
	}
	if f.OutputPolicy == "" {
		f.OutputPolicy = PolicyAccept
	}
}

// Validate проверяет настройки межсетевого экрана целиком.
func (f *FilterState) Validate() error {
	policies := map[string]string{
		"input":   f.InputPolicy,
		"forward": f.ForwardPolicy,
		"output":  f.OutputPolicy,
	}
	for name, value := range policies {
		if value != PolicyAccept && value != PolicyDrop {
			return fmt.Errorf("политика цепочки %s должна быть accept или drop", name)
		}
	}
	if len(f.Rules) > MaxFilterRules {
		return fmt.Errorf("слишком много правил: %d (максимум %d)", len(f.Rules), MaxFilterRules)
	}
	seen := make(map[string]bool, len(f.Rules))
	for i := range f.Rules {
		r := &f.Rules[i]
		if err := r.Validate(); err != nil {
			return fmt.Errorf("правило «%s»: %w", r.Name, err)
		}
		if r.ID == "" {
			return fmt.Errorf("у правила «%s» нет идентификатора", r.Name)
		}
		if seen[r.ID] {
			return fmt.Errorf("повторяющийся идентификатор правила %q", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}

// Validate проверяет одно правило.
func (r *FilterRule) Validate() error {
	// Пустые поля — значения по умолчанию (как в форме Keenetic).
	if r.SrcType == "" {
		r.SrcType = AddrAny
	}
	if r.DstType == "" {
		r.DstType = AddrAny
	}
	if r.Protocol == "" {
		r.Protocol = ProtoAny
	}
	if r.ICMPType == "" {
		r.ICMPType = ICMPNone
	}
	if r.SrcPortOp == "" {
		r.SrcPortOp = PortAny
	}
	if r.DstPortOp == "" {
		r.DstPortOp = PortAny
	}

	// Нормализация: заданный порт при операторе «Любой» — это «Равен»
	// (форма: пользователь вводит порт, ожидая его применения).
	if r.SrcPortOp == PortAny && (r.SrcPortFrom > 0 || r.SrcPortTo > 0) {
		if r.SrcPortTo > r.SrcPortFrom && r.SrcPortTo > 0 {
			r.SrcPortOp = PortRange
		} else {
			r.SrcPortOp = PortEq
		}
	}
	if r.DstPortOp == PortAny && (r.DstPortFrom > 0 || r.DstPortTo > 0) {
		if r.DstPortTo > r.DstPortFrom && r.DstPortTo > 0 {
			r.DstPortOp = PortRange
		} else {
			r.DstPortOp = PortEq
		}
	}
	if r.SrcPortOp == PortEq && r.SrcPortFrom == 0 && r.SrcPortTo > 0 {
		r.SrcPortFrom = r.SrcPortTo
	}
	if r.DstPortOp == PortEq && r.DstPortFrom == 0 && r.DstPortTo > 0 {
		r.DstPortFrom = r.DstPortTo
	}

	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("не задано имя")
	}
	if len(r.Name) > 64 {
		return fmt.Errorf("слишком длинное имя")
	}
	if strings.ContainsAny(r.Name, "\n\r\"") {
		return fmt.Errorf("имя содержит недопустимые символы")
	}
	switch r.Direction {
	case DirInput, DirForward, DirOutput:
	default:
		return fmt.Errorf("направление должно быть input, forward или output")
	}
	switch r.Action {
	case ActionAccept, ActionDrop, ActionReject:
	default:
		return fmt.Errorf("действие должно быть accept, drop или reject")
	}
	if r.Interface != "" && !ifNameRe.MatchString(r.Interface) {
		return fmt.Errorf("недопустимое имя интерфейса: %q", r.Interface)
	}

	// Адреса.
	for _, a := range []struct {
		kind, ip, mask, title string
	}{
		{r.SrcType, r.SrcIP, r.SrcMask, "адрес источника"},
		{r.DstType, r.DstIP, r.DstMask, "адрес назначения"},
	} {
		switch a.kind {
		case AddrAny:
		case AddrHost:
			if net.ParseIP(a.ip) == nil {
				return fmt.Errorf("%s: некорректный IP-адрес %q", a.title, a.ip)
			}
		case AddrSubnet:
			if net.ParseIP(a.ip) == nil {
				return fmt.Errorf("%s: некорректный IP-адрес %q", a.title, a.ip)
			}
			if _, _, err := subnetCIDR(a.ip, a.mask); err != nil {
				return fmt.Errorf("%s: %w", a.title, err)
			}
		default:
			return fmt.Errorf("%s: тип должен быть any, subnet или host", a.title)
		}
	}
	if err := checkAddressFamily(r); err != nil {
		return err
	}

	// Протокол и ICMP.
	switch r.Protocol {
	case ProtoAny, ProtoTCP, ProtoUDP, ProtoICMP, ProtoICMPv6, ProtoESP, ProtoGRE, ProtoIPIP:
	case ProtoCustom:
		if r.ProtocolCode < 0 || r.ProtocolCode > 255 {
			return fmt.Errorf("код протокола должен быть в диапазоне 0–255")
		}
	default:
		return fmt.Errorf("неизвестный протокол %q", r.Protocol)
	}
	if r.Protocol == ProtoICMP || r.Protocol == ProtoICMPv6 {
		switch r.ICMPType {
		case ICMPNone, ICMPManual, ICMPEchoRequest, ICMPEchoReply,
			ICMPNeighSolicit, ICMPNeighAdvert, ICMPRouterSolicit, ICMPRouterAdvert:
		default:
			return fmt.Errorf("неизвестный тип ICMP %q", r.ICMPType)
		}
		if r.ICMPType == ICMPManual && (r.ICMPTypeCode < 0 || r.ICMPTypeCode > 255) {
			return fmt.Errorf("тип ICMP должен быть в диапазоне 0–255")
		}
		if r.ICMPCode != nil && (*r.ICMPCode < 0 || *r.ICMPCode > 255) {
			return fmt.Errorf("код ICMP должен быть в диапазоне 0–255")
		}
	} else if r.ICMPType != "" && r.ICMPType != ICMPNone {
		return fmt.Errorf("тип ICMP указывается только для протоколов icmp и icmpv6")
	}

	// Порты.
	for _, p := range []struct {
		op   string
		from int
		to   int
		what string
	}{
		{r.SrcPortOp, r.SrcPortFrom, r.SrcPortTo, "порт источника"},
		{r.DstPortOp, r.DstPortFrom, r.DstPortTo, "порт назначения"},
	} {
		switch p.op {
		case PortAny:
		case PortEq, PortLt, PortGt:
			if err := checkSinglePort(p.op, p.from); err != nil {
				return fmt.Errorf("%s: %w", p.what, err)
			}
		case PortRange:
			if p.from < 1 || p.from > 65535 || p.to < 1 || p.to > 65535 {
				return fmt.Errorf("%s: порты диапазона должны быть в диапазоне 1–65535", p.what)
			}
			if p.from > p.to {
				return fmt.Errorf("%s: начало диапазона больше конца", p.what)
			}
		default:
			return fmt.Errorf("%s: оператор должен быть any, eq, lt, gt или range", p.what)
		}
	}
	if (r.SrcPortOp != PortAny || r.DstPortOp != PortAny) &&
		r.Protocol != ProtoTCP && r.Protocol != ProtoUDP {
		return fmt.Errorf("порты можно указывать только для протоколов tcp и udp")
	}

	return nil
}

func checkSinglePort(op string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("порт должен быть в диапазоне 1–65535")
	}
	if op == PortLt && port <= 1 {
		return fmt.Errorf("для оператора «меньше» порт должен быть больше 1")
	}
	if op == PortGt && port >= 65535 {
		return fmt.Errorf("для оператора «больше» порт должен быть меньше 65535")
	}
	return nil
}

// checkAddressFamily проверяет согласованность семейств адресов с протоколом.
func checkAddressFamily(r *FilterRule) error {
	families := map[string]bool{}
	for _, a := range []struct{ kind, ip, title string }{
		{r.SrcType, r.SrcIP, "адрес источника"},
		{r.DstType, r.DstIP, "адрес назначения"},
	} {
		if a.kind == AddrAny || a.ip == "" {
			continue
		}
		ip := net.ParseIP(a.ip)
		if ip == nil {
			continue // уже проверено
		}
		if ip.To4() != nil {
			families["inet"] = true
		} else {
			families["inet6"] = true
		}
	}
	if len(families) > 1 {
		return fmt.Errorf("адреса источника и назначения должны быть из одного семейства (IPv4 или IPv6)")
	}
	if families["inet6"] {
		switch r.Protocol {
		case ProtoICMP:
			return fmt.Errorf("протокол icmp — это IPv4; для IPv6 используйте icmpv6")
		case ProtoESP, ProtoGRE, ProtoIPIP, ProtoCustom:
			// допустимо, но сопоставление через meta l4proto работает для обоих семейств
		}
	}
	if families["inet"] && r.Protocol == ProtoICMPv6 {
		return fmt.Errorf("протокол icmpv6 — это IPv6; для IPv4 используйте icmp")
	}
	return nil
}

// subnetCIDR приводит пару «адрес + маска» к CIDR.
// Маска задаётся как полная маска ("255.255.255.0") или как префикс ("24").
func subnetCIDR(ip, mask string) (string, int, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", 0, fmt.Errorf("некорректный IP-адрес %q", ip)
	}
	prefix, err := maskPrefix(mask, parsed.To4() != nil)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%s/%d", parsed.String(), prefix), prefix, nil
}

// maskPrefix преобразует маску в длину префикса.
func maskPrefix(mask string, v4 bool) (int, error) {
	mask = strings.TrimSpace(mask)
	mask = strings.TrimPrefix(mask, "/")
	if mask == "" {
		return 0, fmt.Errorf("не задана маска подсети")
	}
	maxBits := 128
	if v4 {
		maxBits = 32
	}
	if n, err := strconv.Atoi(mask); err == nil {
		if n < 1 || n > maxBits {
			return 0, fmt.Errorf("длина префикса должна быть в диапазоне 1–%d", maxBits)
		}
		return n, nil
	}
	ip := net.ParseIP(mask)
	if ip == nil {
		return 0, fmt.Errorf("некорректная маска подсети %q", mask)
	}
	if v4 {
		ones, bits := net.IPMask(ip.To4()).Size()
		if bits != 32 {
			return 0, fmt.Errorf("некорректная маска подсети %q", mask)
		}
		return ones, nil
	}
	// Для IPv6 маска в полной форме не поддерживается — только префикс.
	return 0, fmt.Errorf("для IPv6 укажите длину префикса, например 64")
}

// PortRangeSpec — диапазон портов, полученный из оператора.
type PortRangeSpec struct {
	From int
	To   int
}

// portRange приводит оператор и значения к диапазону портов.
func portRange(op string, from, to int) (PortRangeSpec, error) {
	switch op {
	case PortEq:
		return PortRangeSpec{From: from, To: from}, nil
	case PortLt:
		return PortRangeSpec{From: 1, To: from - 1}, nil
	case PortGt:
		return PortRangeSpec{From: from + 1, To: 65535}, nil
	case PortRange:
		return PortRangeSpec{From: from, To: to}, nil
	default:
		return PortRangeSpec{}, fmt.Errorf("оператор порта %q не поддерживается", op)
	}
}

// NewFilterRuleID создаёт идентификатор правила фильтрации.
func NewFilterRuleID() string {
	return fmt.Sprintf("fr-%d", time.Now().UnixNano()%1_000_000_000)
}
