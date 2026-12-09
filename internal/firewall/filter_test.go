package firewall

import (
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	good := map[string][]PortSpec{
		"22":         {{From: 22, To: 22}},
		"80,443":     {{From: 80, To: 80}, {From: 443, To: 443}},
		"8000-8010":  {{From: 8000, To: 8010}},
		"80, 443":    {{From: 80, To: 80}, {From: 443, To: 443}},
		"1,20-25,80": {{From: 1, To: 1}, {From: 20, To: 25}, {From: 80, To: 80}},
	}
	for spec, want := range good {
		got, err := ParsePorts(spec)
		if err != nil {
			t.Errorf("ParsePorts(%q): %v", spec, err)
			continue
		}
		if len(got) != len(want) {
			t.Errorf("ParsePorts(%q) = %v, ожидалось %v", spec, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("ParsePorts(%q)[%d] = %+v, ожидалось %+v", spec, i, got[i], want[i])
			}
		}
	}

	bad := []string{"", "0", "70000", "abc", "10-5", "22,", ",22", "1-2-3", "-5"}
	for _, spec := range bad {
		if _, err := ParsePorts(spec); err == nil {
			t.Errorf("ParsePorts(%q) должен был отклонить значение", spec)
		}
	}
}

func validRule() FilterRule {
	return FilterRule{
		ID: "fr-1", Name: "SSH", Enabled: true,
		Direction: DirInput, Action: ActionAccept, Protocol: "tcp",
		SrcAddress: "192.0.2.0/24", DstPort: "22",
	}
}

func TestFilterRuleValidate(t *testing.T) {
	base := validRule()
	if err := base.Validate(); err != nil {
		t.Errorf("корректное правило отклонено: %v", err)
	}

	cases := map[string]func(*FilterRule){
		"пустое имя":        func(r *FilterRule) { r.Name = "" },
		"имя с кавычкой":    func(r *FilterRule) { r.Name = `evil" comment` },
		"направление":       func(r *FilterRule) { r.Direction = "sideways" },
		"действие":          func(r *FilterRule) { r.Action = "masquerade" },
		"протокол":          func(r *FilterRule) { r.Protocol = "gre" },
		"порты без tcp/udp": func(r *FilterRule) { r.Protocol = "icmp" },
		"мусорные порты":    func(r *FilterRule) { r.DstPort = "http" },
		"мусорный адрес":    func(r *FilterRule) { r.SrcAddress = "сеть" },
		"смешанные семейства": func(r *FilterRule) {
			r.SrcAddress = "192.0.2.1"
			r.DstAddress = "2001:db8::1"
		},
		"icmp с IPv6": func(r *FilterRule) {
			r.Protocol = "icmp"
			r.DstPort = ""
			r.SrcAddress = "2001:db8::1"
		},
		"icmpv6 с IPv4": func(r *FilterRule) {
			r.Protocol = "icmpv6"
			r.DstPort = ""
			r.SrcAddress = "192.0.2.1"
		},
		"интерфейс": func(r *FilterRule) { r.Interface = "bad iface" },
	}
	for name, mutate := range cases {
		r := validRule()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: правило должно быть отклонено", name)
		}
	}
}

func TestFilterStateValidate(t *testing.T) {
	st := FilterState{
		InputPolicy: PolicyDrop, ForwardPolicy: PolicyDrop, OutputPolicy: PolicyAccept,
		Rules: []FilterRule{validRule()},
	}
	if err := st.Validate(); err != nil {
		t.Errorf("корректное состояние отклонено: %v", err)
	}

	st.InputPolicy = "block"
	if err := st.Validate(); err == nil {
		t.Error("недопустимая политика должна отклоняться")
	}
	st.InputPolicy = PolicyDrop

	st.Rules[0].ID = ""
	if err := st.Validate(); err == nil {
		t.Error("правило без идентификатора должно отклоняться")
	}
}

func TestRenderFilterChains(t *testing.T) {
	st := &State{
		Filter: FilterState{
			InputPolicy:   PolicyDrop,
			ForwardPolicy: PolicyDrop,
			OutputPolicy:  PolicyAccept,
			Rules: []FilterRule{
				{
					ID: "fr-1", Name: "Панель", Enabled: true,
					Direction: DirInput, Action: ActionAccept, Protocol: "tcp",
					DstPort: "443",
				},
				{
					ID: "fr-2", Name: "Транзит", Enabled: true,
					Direction: DirForward, Action: ActionDrop,
					SrcAddress: "198.51.100.0/24",
				},
				{
					ID: "fr-3", Name: "Выключено", Enabled: false,
					Direction: DirOutput, Action: ActionDrop,
				},
			},
		},
	}
	rules := RenderState(st)

	for _, want := range []string{
		"type filter hook input priority filter; policy drop;",
		"type filter hook forward priority filter; policy drop;",
		"type filter hook output priority filter; policy accept;",
		"ct state established,related accept",
		"ct state invalid drop",
		`iifname "lo" accept`,
		"udp sport 67 udp dport 68 accept",
		"icmpv6 type { nd-router-solicit",
		`tcp dport 443 accept comment "netmgr:rule:fr-1"`,
		`ip saddr 198.51.100.0/24 drop comment "netmgr:rule:fr-2"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("в правилах нет %q\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "fr-3") {
		t.Errorf("выключенное правило попало в набор:\n%s", rules)
	}
}

func TestRenderFilterPortsAndIPv6(t *testing.T) {
	st := &State{
		Filter: FilterState{
			InputPolicy: PolicyAccept, ForwardPolicy: PolicyAccept, OutputPolicy: PolicyAccept,
			Rules: []FilterRule{
				{
					ID: "fr-1", Name: "Диапазон", Enabled: true,
					Direction: DirInput, Action: ActionAccept, Protocol: "udp",
					SrcPort: "1024-65535", DstPort: "53,123",
				},
				{
					ID: "fr-2", Name: "IPv6", Enabled: true,
					Direction: DirOutput, Action: ActionReject, Protocol: "icmpv6",
					SrcAddress: "2001:db8::/32",
				},
			},
		},
	}
	rules := RenderState(st)
	for _, want := range []string{
		"udp sport { 1024-65535 } udp dport { 53, 123 } accept",
		`ip6 saddr 2001:db8::/32 meta l4proto icmpv6 reject comment "netmgr:rule:fr-2"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("в правилах нет %q\n%s", want, rules)
		}
	}
}

func TestDefaultFilterNormalized(t *testing.T) {
	st := &State{}
	st.Filter.normalize()
	if st.Filter.InputPolicy != PolicyAccept || st.Filter.ForwardPolicy != PolicyAccept || st.Filter.OutputPolicy != PolicyAccept {
		t.Errorf("политики по умолчанию неверны: %+v", st.Filter)
	}
}
