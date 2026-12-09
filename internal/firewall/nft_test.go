package firewall

import (
	"strings"
	"testing"
)

func testState() *State {
	return &State{
		Forwarding:    true,
		NATEnabled:    true,
		NATInterfaces: []string{"ens224"},
		PortForwards: []PortForward{
			{
				ID: "pf-1", Name: "Веб-сервер", Enabled: true,
				Protocol: "tcp", Interface: "ens224",
				ExternalPort: 443, TargetIP: "192.168.1.10", TargetPort: 8443,
			},
			{
				ID: "pf-2", Name: "SSH", Enabled: false,
				Protocol: "tcp", Interface: "",
				ExternalPort: 2222, TargetIP: "192.168.1.20", TargetPort: 22,
			},
		},
	}
}

func TestRenderState(t *testing.T) {
	rules := RenderState(testState())

	for _, want := range []string{
		"table inet netmgr {",
		"type nat hook postrouting priority srcnat; policy accept;",
		`oifname "ens224" masquerade comment "netmgr:nat"`,
		"type nat hook prerouting priority dstnat; policy accept;",
		`iifname "ens224" tcp dport 443 dnat ip to 192.168.1.10:8443 comment "netmgr:pf:pf-1"`,
		`ct status dnat ip daddr 192.168.1.10 tcp dport 8443 accept comment "netmgr:pf-accept:pf-1"`,
		"ct state established,related accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("в правилах нет %q\n%s", want, rules)
		}
	}
	// Выключенное правило не должно попадать в набор.
	if strings.Contains(rules, "pf-2") {
		t.Errorf("выключенное правило попало в правила:\n%s", rules)
	}
}

func TestRenderMultipleNATInterfaces(t *testing.T) {
	st := testState()
	st.NATInterfaces = []string{"ens224", "ens192"}
	rules := RenderState(st)
	if !strings.Contains(rules, `oifname { "ens224", "ens192" } masquerade`) {
		t.Errorf("маскарад для нескольких интерфейсов некорректен:\n%s", rules)
	}
}

func TestRenderDisabledNAT(t *testing.T) {
	st := testState()
	st.NATEnabled = false
	st.PortForwards = nil
	rules := RenderState(st)
	if strings.Contains(rules, "masquerade") {
		t.Errorf("masquerade присутствует при выключенном NAT:\n%s", rules)
	}
	// Пустая таблица — валидный синтаксис.
	if !strings.Contains(rules, "table inet netmgr {") {
		t.Errorf("таблица не описана:\n%s", rules)
	}
}

func TestValidatePortForward(t *testing.T) {
	good := PortForward{
		Name: "x", Protocol: "tcp", ExternalPort: 1000,
		TargetIP: "192.168.1.5", TargetPort: 22,
	}
	if err := good.Validate(); err != nil {
		t.Errorf("корректное правило отклонено: %v", err)
	}

	bad := []PortForward{
		{Name: "", Protocol: "tcp", ExternalPort: 1, TargetIP: "1.2.3.4", TargetPort: 1},
		{Name: "x", Protocol: "icmp", ExternalPort: 1, TargetIP: "1.2.3.4", TargetPort: 1},
		{Name: "x", Protocol: "tcp", ExternalPort: 0, TargetIP: "1.2.3.4", TargetPort: 1},
		{Name: "x", Protocol: "tcp", ExternalPort: 70000, TargetIP: "1.2.3.4", TargetPort: 1},
		{Name: "x", Protocol: "tcp", ExternalPort: 1, TargetIP: "not-an-ip", TargetPort: 1},
		{Name: "x", Protocol: "tcp", ExternalPort: 1, TargetIP: "1.2.3.4", TargetPort: 0},
		{Name: "x", Protocol: "tcp", ExternalPort: 1, TargetIP: "1.2.3.4", TargetPort: 1, Interface: "bad iface"},
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("правило %d должно быть отклонено", i)
		}
	}
}

func TestCheckConflicts(t *testing.T) {
	st := testState()
	conflict := PortForward{
		ID: "pf-9", Name: "другое", Enabled: true,
		Protocol: "tcp", Interface: "ens224",
		ExternalPort: 443, TargetIP: "192.168.1.99", TargetPort: 80,
	}
	if err := st.CheckConflicts(conflict); err == nil {
		t.Error("конфликтующее правило не обнаружено")
	}
	// Другой порт — конфликта нет.
	conflict.ExternalPort = 80
	if err := st.CheckConflicts(conflict); err != nil {
		t.Errorf("ложный конфликт: %v", err)
	}
	// Выключенное правило не конфликтует.
	conflict.ExternalPort = 2222
	if err := st.CheckConflicts(conflict); err != nil {
		t.Errorf("выключенное правило не должно конфликтовать: %v", err)
	}
}

func TestValidateNAT(t *testing.T) {
	if err := ValidateNAT(true, nil); err == nil {
		t.Error("NAT без интерфейсов должен отклоняться")
	}
	if err := ValidateNAT(false, nil); err != nil {
		t.Errorf("выключенный NAT не должен требовать интерфейсы: %v", err)
	}
	if err := ValidateNAT(true, []string{"ens224"}); err != nil {
		t.Errorf("корректный NAT отклонён: %v", err)
	}
	if err := ValidateNAT(true, []string{"bad name"}); err == nil {
		t.Error("некорректное имя интерфейса пропущено")
	}
}
