package firewall

import (
	"strings"
	"testing"
)

func TestEgressRuleValidate(t *testing.T) {
	rule := EgressRule{Source: "10.1.0.5", Address: "203.0.113.7"}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if rule.Source != "10.1.0.5" || rule.Address != "203.0.113.7" {
		t.Errorf("канонический вид: %+v", rule)
	}
	if rule.Name == "" {
		t.Error("название должно подставиться")
	}

	// Сеть приводится к каноническому виду.
	net := EgressRule{Name: "Офис", Source: "10.1.0.0/24", Address: "203.0.113.8"}
	if err := net.Validate(); err != nil {
		t.Fatal(err)
	}
	if net.Source != "10.1.0.0/24" || net.Name != "Офис" {
		t.Errorf("сеть: %+v", net)
	}

	bad := []EgressRule{
		{Source: "", Address: "203.0.113.7"},
		{Source: "10.1.0.0/33", Address: "203.0.113.7"},
		{Source: "host.local", Address: "203.0.113.7"},
		{Source: "2001:db8::1", Address: "203.0.113.7"},
		{Source: "10.1.0.5", Address: ""},
		{Source: "10.1.0.5", Address: "10.1.0.0/24"},
		{Source: "10.1.0.5", Address: "0.0.0.0"},
		{Source: "10.1.0.5", Address: "255.255.255.255"},
	}
	for _, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("должно быть отклонено: %+v", r)
		}
	}
}

func TestValidateEgress(t *testing.T) {
	rules := []EgressRule{
		{Source: "10.1.0.5", Address: "203.0.113.7"},
		{Source: "10.1.0.7", Address: "203.0.113.7"},
	}
	if err := ValidateEgress(rules); err != nil {
		t.Fatal(err)
	}
	// Повтор внутреннего адреса.
	if err := ValidateEgress([]EgressRule{
		{Source: "10.1.0.5", Address: "203.0.113.7"},
		{Source: "10.1.0.5/32", Address: "203.0.113.8"},
	}); err == nil {
		t.Error("повтор адреса должен быть отклонён")
	}
}

func TestRenderStateEgress(t *testing.T) {
	st := &State{
		NATEnabled:    true,
		NATInterfaces: []string{"ens224"},
		Egress: []EgressRule{
			{ID: "e1", Enabled: true, Source: "10.1.0.5", Address: "203.0.113.7"},
			{ID: "e2", Enabled: false, Source: "10.1.0.0/24", Address: "203.0.113.8"},
		},
	}
	rules := RenderState(st)
	want := `ip saddr 10.1.0.5 oifname "ens224" snat to 203.0.113.7 comment "netmgr:egress:e1"`
	if !strings.Contains(rules, want) {
		t.Errorf("нет правила выхода:\n%s", rules)
	}
	if strings.Contains(rules, "netmgr:egress:e2") {
		t.Error("выключенное правило не должно попадать в правила")
	}
	// Правило выхода идёт раньше маскарада.
	if strings.Index(rules, "netmgr:egress:e1") > strings.Index(rules, "netmgr:nat\"") {
		t.Error("правило выхода должно идти раньше маскарада")
	}
}
