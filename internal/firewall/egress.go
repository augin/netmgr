package firewall

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// MaxEgressRules — ограничение числа правил исходящего NAT.
const MaxEgressRules = 64

// NewEgressID — идентификатор правила исходящего NAT.
func NewEgressID() string {
	return fmt.Sprintf("eg-%d", time.Now().UnixNano()%1_000_000_000)
}

// EgressRule — правило исходящего NAT (раздел «Маршрутизация и NAT» →
// «Выход»): трафик внутреннего адреса или сети выходит в интернет с
// подставленного адреса, а не с адреса интерфейса.
type EgressRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Source    string    `json:"source"`  // внутренний адрес или сеть: «10.1.0.5», «10.1.0.0/24»
	Address   string    `json:"address"` // адрес, с которого выходит трафик
	CreatedAt time.Time `json:"created_at"`
}

// Validate проверяет правило и приводит адреса к каноническому виду.
func (r *EgressRule) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	r.Source = strings.TrimSpace(r.Source)
	r.Address = strings.TrimSpace(r.Address)
	if r.Source == "" {
		return errors.New("укажите внутренний адрес или сеть")
	}
	source, err := parseEgressSource(r.Source)
	if err != nil {
		return err
	}
	ip := net.ParseIP(r.Address)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("адрес выхода %q не похож на IPv4-адрес", r.Address)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return fmt.Errorf("адрес выхода %q не подходит", r.Address)
	}
	r.Source = source
	r.Address = ip.To4().String()
	if r.Name == "" {
		r.Name = "Выход " + r.Source
	}
	return nil
}

// parseEgressSource разбирает внутренний адрес или сеть и возвращает
// их в каноническом виде.
func parseEgressSource(src string) (string, error) {
	if strings.Contains(src, "/") {
		ip, ipNet, err := net.ParseCIDR(src)
		if err != nil || ip.To4() == nil {
			return "", fmt.Errorf("сеть %q не похожа на IPv4-сеть вида 10.1.0.0/24", src)
		}
		// /32 — это тот же адрес, что и без маски.
		if ones, bits := ipNet.Mask.Size(); ones == bits {
			return ipNet.IP.String(), nil
		}
		return ipNet.String(), nil
	}
	ip := net.ParseIP(src)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("адрес %q не похож на IPv4-адрес", src)
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", fmt.Errorf("адрес %q не подходит", src)
	}
	return ip.To4().String(), nil
}

// ValidateEgress проверяет список правил исходящего NAT целиком:
// лимит и повторы внутренних адресов.
func ValidateEgress(rules []EgressRule) error {
	if len(rules) > MaxEgressRules {
		return fmt.Errorf("правил исходящего NAT не больше %d", MaxEgressRules)
	}
	seen := map[string]bool{}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return err
		}
		if seen[rules[i].Source] {
			return fmt.Errorf("на %s уже настроен выход", rules[i].Source)
		}
		seen[rules[i].Source] = true
	}
	return nil
}
