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

// MaxFilterRules — ограничение числа правил фильтрации.
const MaxFilterRules = 256

// FilterRule — правило межсетевого экрана (финальная фильтрация пакетов).
type FilterRule struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Direction  string `json:"direction"`   // input | forward | output
	Action     string `json:"action"`      // accept | drop | reject
	Protocol   string `json:"protocol"`    // "" (любой) | tcp | udp | icmp | icmpv6
	SrcAddress string `json:"src_address"` // IP или CIDR, пусто — любой
	DstAddress string `json:"dst_address"`
	SrcPort    string `json:"src_port"` // "22" | "80,443" | "8000-8010"
	DstPort    string `json:"dst_port"`
	Interface  string `json:"interface"` // входящий (input/forward) или исходящий (output)
}

// FilterState — настройки межсетевого экрана.
type FilterState struct {
	InputPolicy   string       `json:"input_policy"`   // accept | drop
	ForwardPolicy string       `json:"forward_policy"` // accept | drop
	OutputPolicy  string       `json:"output_policy"`  // accept | drop
	Rules         []FilterRule `json:"rules"`
}

// normalize выставляет политики по умолчанию (открытый экран — как раньше).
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
	switch r.Protocol {
	case "", "tcp", "udp", "icmp", "icmpv6":
	default:
		return fmt.Errorf("протокол должен быть tcp, udp, icmp или icmpv6")
	}

	hasPorts := r.SrcPort != "" || r.DstPort != ""
	if hasPorts && r.Protocol != "tcp" && r.Protocol != "udp" {
		return fmt.Errorf("порты можно указывать только для tcp и udp")
	}
	if r.SrcPort != "" {
		if _, err := ParsePorts(r.SrcPort); err != nil {
			return fmt.Errorf("исходные порты: %w", err)
		}
	}
	if r.DstPort != "" {
		if _, err := ParsePorts(r.DstPort); err != nil {
			return fmt.Errorf("назначенные порты: %w", err)
		}
	}

	families := map[string]int{}
	for field, value := range map[string]string{"адрес источника": r.SrcAddress, "адрес назначения": r.DstAddress} {
		if value == "" {
			continue
		}
		family, err := addressFamily(value)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		families[family]++
	}
	if len(families) > 1 {
		return fmt.Errorf("адреса источника и назначения должны быть из одного семейства (IPv4 или IPv6)")
	}
	if r.Protocol == "icmp" {
		for _, value := range []string{r.SrcAddress, r.DstAddress} {
			if value != "" {
				if family, _ := addressFamily(value); family == "inet6" {
					return fmt.Errorf("протокол icmp — это IPv4; для IPv6 используйте icmpv6")
				}
			}
		}
	}
	if r.Protocol == "icmpv6" {
		for _, value := range []string{r.SrcAddress, r.DstAddress} {
			if value != "" {
				if family, _ := addressFamily(value); family == "inet" {
					return fmt.Errorf("протокол icmpv6 — это IPv6; для IPv4 используйте icmp")
				}
			}
		}
	}

	if r.Interface != "" && !ifNameRe.MatchString(r.Interface) {
		return fmt.Errorf("недопустимое имя интерфейса: %q", r.Interface)
	}
	return nil
}

// NewFilterRuleID создаёт идентификатор правила фильтрации.
func NewFilterRuleID() string {
	return fmt.Sprintf("fr-%d", time.Now().UnixNano()%1_000_000_000)
}

// PortSpec — элемент списка портов: одиночный порт или диапазон.
type PortSpec struct {
	From int
	To   int // равен From для одиночного порта
}

// ParsePorts разбирает спецификацию портов: "22", "80,443", "8000-8010".
func ParsePorts(spec string) ([]PortSpec, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("пустой список портов")
	}
	var out []PortSpec
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("пустой элемент в списке портов")
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			from, err := parsePort(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, err
			}
			to, err := parsePort(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, err
			}
			if from > to {
				return nil, fmt.Errorf("в диапазоне %q начало больше конца", part)
			}
			out = append(out, PortSpec{From: from, To: to})
			continue
		}
		port, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		out = append(out, PortSpec{From: port, To: port})
	}
	return out, nil
}

func parsePort(value string) (int, error) {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("некорректный порт: %q", value)
	}
	return port, nil
}

// addressFamily возвращает "inet" для IPv4 и "inet6" для IPv6.
func addressFamily(value string) (string, error) {
	host := value
	if strings.Contains(value, "/") {
		ip, _, err := net.ParseCIDR(value)
		if err != nil {
			return "", fmt.Errorf("некорректный префикс: %q", value)
		}
		host = ip.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("некорректный адрес: %q", value)
	}
	if ip.To4() != nil {
		return "inet", nil
	}
	return "inet6", nil
}
