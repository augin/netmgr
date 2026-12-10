package firewall

import (
	"strings"
	"testing"
)

func TestMaskPrefix(t *testing.T) {
	cases := map[string]struct {
		mask string
		v4   bool
		want int
		bad  bool
	}{
		"полная маска /24":    {"255.255.255.0", true, 24, false},
		"полная маска /32":    {"255.255.255.255", true, 32, false},
		"префикс":             {"24", true, 24, false},
		"префикс со слэшем":   {"/24", true, 24, false},
		"нечётная маска":      {"255.255.0.255", true, 0, true},
		"мусор":               {"abc", true, 0, true},
		"превышение префикса": {"33", true, 0, true},
		"ipv6 префикс":        {"64", false, 64, false},
	}
	for name, tc := range cases {
		got, err := maskPrefix(tc.mask, tc.v4)
		if tc.bad {
			if err == nil {
				t.Errorf("%s: ожидалась ошибка", name)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got (%d, %v), want %d", name, got, err, tc.want)
		}
	}
}

func TestSubnetCIDR(t *testing.T) {
	cidr, prefix, err := subnetCIDR("192.0.2.5", "255.255.255.0")
	if err != nil || cidr != "192.0.2.5/24" || prefix != 24 {
		t.Errorf("subnetCIDR = (%q, %d, %v)", cidr, prefix, err)
	}
	if _, _, err := subnetCIDR("не-адрес", "24"); err == nil {
		t.Error("ожидалась ошибка для некорректного адреса")
	}
}

func TestPortRange(t *testing.T) {
	cases := []struct {
		op       string
		from, to int
		wantFrom int
		wantTo   int
		bad      bool
	}{
		{PortEq, 22, 0, 22, 22, false},
		{PortLt, 1024, 0, 1, 1023, false},
		{PortGt, 1024, 0, 1025, 65535, false},
		{PortRange, 8000, 8010, 8000, 8010, false},
		{PortAny, 0, 0, 0, 0, true},
	}
	for _, tc := range cases {
		got, err := portRange(tc.op, tc.from, tc.to)
		if tc.bad {
			if err == nil {
				t.Errorf("порт: оператор %s должен быть отклонён", tc.op)
			}
			continue
		}
		if err != nil || got.From != tc.wantFrom || got.To != tc.wantTo {
			t.Errorf("порт: %s(%d,%d) = %+v, %v; want %d-%d", tc.op, tc.from, tc.to, got, err, tc.wantFrom, tc.wantTo)
		}
	}
}

func validRule() FilterRule {
	return FilterRule{
		ID: "fr-1", Name: "SSH", Enabled: true,
		Direction: DirInput, Action: ActionAccept,
		SrcType: AddrSubnet, SrcIP: "192.0.2.0", SrcMask: "255.255.255.0",
		DstType:   AddrAny,
		Protocol:  ProtoTCP,
		DstPortOp: PortEq, DstPortFrom: 22,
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
		"интерфейс":         func(r *FilterRule) { r.Interface = "bad iface" },
		"тип адреса":        func(r *FilterRule) { r.SrcType = "broadcast" },
		"мусорный IP":       func(r *FilterRule) { r.SrcIP = "сеть" },
		"мусорная маска":    func(r *FilterRule) { r.SrcMask = "abc" },
		"подсеть без маски": func(r *FilterRule) { r.SrcMask = "" },
		"смешанные семейства": func(r *FilterRule) {
			r.DstType = AddrHost
			r.DstIP = "2001:db8::1"
		},
		"протокол": func(r *FilterRule) { r.Protocol = "sctp" },
		"custom без кода": func(r *FilterRule) {
			r.Protocol = ProtoCustom
			r.ProtocolCode = 300
			r.DstPortOp = PortAny
			r.DstPortFrom = 0
		},
		"порты без tcp/udp":  func(r *FilterRule) { r.Protocol = ProtoESP },
		"порт вне диапазона": func(r *FilterRule) { r.DstPortFrom = 70000 },
		"lt с портом 1": func(r *FilterRule) {
			r.DstPortOp = PortLt
			r.DstPortFrom = 1
		},
		"range с перевёртом": func(r *FilterRule) {
			r.DstPortOp = PortRange
			r.DstPortFrom = 9000
			r.DstPortTo = 8000
		},
		"icmp с IPv6": func(r *FilterRule) {
			r.Protocol = ProtoICMP
			r.DstPortOp = PortAny
			r.DstPortFrom = 0
			r.SrcType = AddrHost
			r.SrcIP = "2001:db8::1"
			r.SrcMask = ""
		},
		"icmpv6 с IPv4": func(r *FilterRule) {
			r.Protocol = ProtoICMPv6
			r.DstPortOp = PortAny
			r.DstPortFrom = 0
		},
		"неизвестный тип ICMP": func(r *FilterRule) {
			r.Protocol = ProtoICMP
			r.DstPortOp = PortAny
			r.DstPortFrom = 0
			r.ICMPType = "unreachable-x"
		},
		"тип ICMP не для icmp": func(r *FilterRule) {
			r.ICMPType = ICMPEchoRequest
		},
		"ручной тип ICMP вне диапазона": func(r *FilterRule) {
			r.Protocol = ProtoICMP
			r.DstPortOp = PortAny
			r.DstPortFrom = 0
			r.ICMPType = ICMPManual
			r.ICMPTypeCode = 300
		},
	}
	for name, mutate := range cases {
		r := validRule()
		r.ICMPCode = nil
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: правило должно быть отклонено", name)
		}
	}
}

func TestFilterStateValidate(t *testing.T) {
	r := validRule()
	r.ICMPCode = nil
	st := FilterState{
		InputPolicy: PolicyDrop, ForwardPolicy: PolicyDrop, OutputPolicy: PolicyAccept,
		Rules: []FilterRule{r},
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

func TestRenderFilterRules(t *testing.T) {
	code := 3
	st := &State{
		Filter: FilterState{
			InputPolicy:   PolicyDrop,
			ForwardPolicy: PolicyDrop,
			OutputPolicy:  PolicyAccept,
			Rules: []FilterRule{
				{
					ID: "fr-1", Name: "Панель", Enabled: true,
					Direction: DirInput, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoTCP, DstPortOp: PortEq, DstPortFrom: 443,
				},
				{
					ID: "fr-2", Name: "SSH из офиса", Enabled: true,
					Direction: DirInput, Action: ActionAccept,
					SrcType: AddrSubnet, SrcIP: "192.0.2.0", SrcMask: "255.255.255.0",
					DstType:  AddrAny,
					Protocol: ProtoTCP, DstPortOp: PortEq, DstPortFrom: 22,
				},
				{
					ID: "fr-3", Name: "Диапазон", Enabled: true,
					Direction: DirForward, Action: ActionDrop,
					SrcType: AddrAny, DstType: AddrHost, DstIP: "198.51.100.7",
					Protocol:  ProtoUDP,
					SrcPortOp: PortGt, SrcPortFrom: 1023,
					DstPortOp: PortRange, DstPortFrom: 8000, DstPortTo: 8010,
				},
				{
					ID: "fr-4", Name: "ESP", Enabled: true,
					Direction: DirForward, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoESP,
				},
				{
					ID: "fr-5", Name: "Свой протокол", Enabled: true,
					Direction: DirForward, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoCustom, ProtocolCode: code,
				},
				{
					ID: "fr-6", Name: "Ping", Enabled: true,
					Direction: DirInput, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoICMP, ICMPType: ICMPEchoRequest,
				},
				{
					ID: "fr-7", Name: "Выключено", Enabled: false,
					Direction: DirOutput, Action: ActionDrop,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoAny,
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
		`tcp dport 443 accept comment "netmgr:rule:fr-1"`,
		`ip saddr 192.0.2.0/24 tcp dport 22 accept comment "netmgr:rule:fr-2"`,
		`ip daddr 198.51.100.7 udp sport 1024-65535 udp dport 8000-8010 drop comment "netmgr:rule:fr-3"`,
		`meta l4proto esp accept comment "netmgr:rule:fr-4"`,
		`meta l4proto 3 accept comment "netmgr:rule:fr-5"`,
		`icmp type echo-request accept comment "netmgr:rule:fr-6"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("в правилах нет %q\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "fr-7") {
		t.Errorf("выключенное правило попало в набор:\n%s", rules)
	}
}

func TestRenderProtocolWithoutPorts(t *testing.T) {
	// Протокол без портов: голый `tcp`/`udp` — синтаксическая ошибка nft,
	// нужен meta l4proto.
	st := &State{
		Filter: FilterState{
			InputPolicy: PolicyAccept, ForwardPolicy: PolicyAccept, OutputPolicy: PolicyAccept,
			Rules: []FilterRule{
				{
					ID: "fr-1", Name: "Весь TCP", Enabled: true,
					Direction: DirInput, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoTCP,
				},
				{
					ID: "fr-2", Name: "Весь UDP", Enabled: true,
					Direction: DirForward, Action: ActionDrop,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoUDP,
				},
			},
		},
	}
	rules := RenderState(st)
	for _, want := range []string{
		`meta l4proto tcp accept comment "netmgr:rule:fr-1"`,
		`meta l4proto udp drop comment "netmgr:rule:fr-2"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("нет %q\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "\ttcp accept") || strings.Contains(rules, "\tudp drop") {
		t.Errorf("голый протокол без payload недопустим:\n%s", rules)
	}
}

func TestRenderICMPv6Manual(t *testing.T) {
	code := 1
	st := &State{
		Filter: FilterState{
			InputPolicy: PolicyAccept, ForwardPolicy: PolicyAccept, OutputPolicy: PolicyAccept,
			Rules: []FilterRule{
				{
					ID: "fr-1", Name: "ND", Enabled: true,
					Direction: DirInput, Action: ActionAccept,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoICMPv6, ICMPType: ICMPNeighSolicit,
				},
				{
					ID: "fr-2", Name: "Ручной тип", Enabled: true,
					Direction: DirInput, Action: ActionDrop,
					SrcType: AddrAny, DstType: AddrAny,
					Protocol: ProtoICMPv6, ICMPType: ICMPManual, ICMPTypeCode: 128, ICMPCode: &code,
				},
			},
		},
	}
	rules := RenderState(st)
	for _, want := range []string{
		`icmpv6 type nd-neighbor-solicit accept comment "netmgr:rule:fr-1"`,
		`icmpv6 type 128 icmpv6 code 1 drop comment "netmgr:rule:fr-2"`,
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

func TestPortOperatorNormalization(t *testing.T) {
	// Порт задан при операторе «Любой» — нормализуется в «Равен».
	r := validRule()
	r.DstPortOp = PortAny
	r.DstPortFrom = 666
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.DstPortOp != PortEq || r.DstPortFrom != 666 {
		t.Errorf("нормализация eq: %+v", r)
	}

	// Диапазон при операторе «Любой».
	r2 := validRule()
	r2.DstPortOp = PortAny
	r2.DstPortFrom = 1000
	r2.DstPortTo = 2000
	if err := r2.Validate(); err != nil {
		t.Fatal(err)
	}
	if r2.DstPortOp != PortRange {
		t.Errorf("нормализация range: %+v", r2)
	}

	// Пустое значение для «Равен» берётся из второго поля.
	r3 := validRule()
	r3.DstPortOp = PortEq
	r3.DstPortFrom = 0
	r3.DstPortTo = 443
	if err := r3.Validate(); err != nil {
		t.Fatal(err)
	}
	if r3.DstPortFrom != 443 {
		t.Errorf("eq с пустым первым полем: %+v", r3)
	}
}

func TestRenderVPNNAT(t *testing.T) {
	// NAT для клиентов сервера VPN рендерится независимо от общего NAT.
	st := &State{
		Filter: FilterState{
			InputPolicy: PolicyAccept, ForwardPolicy: PolicyAccept, OutputPolicy: PolicyAccept,
		},
		VPNNAT: []string{"192.0.2.0/24"},
	}
	rules := RenderState(st)
	want := `ip saddr 192.0.2.0/24 masquerade comment "netmgr:nat-vpn"`
	if !strings.Contains(rules, want) {
		t.Errorf("нет правила NAT VPN:\n%s", rules)
	}

	// Некорректная подсеть отклоняется перед применением.
	st.VPNNAT = []string{"не-подсеть"}
	if err := st.NATEnabledCheck(); err == nil {
		t.Error("ожидалась ошибка валидации подсети NAT VPN")
	}
}

func TestRenderVPNAccessRules(t *testing.T) {
	// Режим NAT «Интернет» и доступ клиентов VPN в LAN.
	st := &State{
		Filter: FilterState{
			InputPolicy: PolicyAccept, ForwardPolicy: PolicyDrop, OutputPolicy: PolicyAccept,
		},
		VPNNATInternet: []string{"192.0.2.0/24"},
		VPNLAN:         []VPNLANRule{{Iface: "nwg1", Subnet: "10.1.0.0/24"}},
	}
	rules := RenderState(st)
	for _, want := range []string{
		`ip saddr 192.0.2.0/24 ip daddr != {`,
		`masquerade comment "netmgr:nat-vpn-net"`,
		`iifname "nwg1" ip daddr 10.1.0.0/24 accept comment "netmgr:vpn-lan"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("нет %q:\n%s", want, rules)
		}
	}
	// Доступ LAN идёт ПОСЛЕ правил пользователя (явный запрет приоритетнее).
	if strings.Index(rules, "netmgr:vpn-lan") < strings.Index(rules, "netmgr:rule:") {
		t.Error("правило LAN должно идти после правил пользователя")
	}

	// Валидация.
	st.VPNLAN = []VPNLANRule{{Iface: "плохое имя", Subnet: "10.1.0.0/24"}}
	if err := st.NATEnabledCheck(); err == nil {
		t.Error("ожидалась ошибка валидации имени интерфейса LAN")
	}
	st.VPNLAN = []VPNLANRule{{Iface: "nwg1", Subnet: "не-подсеть"}}
	if err := st.NATEnabledCheck(); err == nil {
		t.Error("ожидалась ошибка валидации подсети LAN")
	}
}
