package netif

import (
	"strings"
	"testing"
)

const sample = `# This file describes the network interfaces available on your system
# and how to activate them. For more information, see interfaces(5).

source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# The primary network interface
allow-hotplug ens224
iface ens224 inet static
	address 93.95.101.153/25
	gateway 93.95.101.129
	# dns-* options are implemented by the resolvconf package, if installed
	dns-nameservers 1.1.1.1 8.8.8.8
`

func TestParseSample(t *testing.T) {
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	stanzas := f.List()
	if len(stanzas) != 2 {
		t.Fatalf("ожидалось 2 stanza, получено %d", len(stanzas))
	}
	lo := f.Get("lo", "inet")
	if lo == nil || lo.Method != "loopback" || !lo.Auto {
		t.Fatalf("некорректная stanza lo: %+v", lo)
	}
	ens := f.Get("ens224", "inet")
	if ens == nil {
		t.Fatal("stanza ens224 не найдена")
	}
	if ens.Method != "static" || !ens.AllowHotplug {
		t.Fatalf("некорректная stanza ens224: %+v", ens)
	}
	cfg := ToConfig(ens)
	if cfg.Address != "93.95.101.153/25" {
		t.Errorf("address = %q", cfg.Address)
	}
	if cfg.Gateway != "93.95.101.129" {
		t.Errorf("gateway = %q", cfg.Gateway)
	}
	if len(cfg.DNS) != 2 || cfg.DNS[0] != "1.1.1.1" {
		t.Errorf("dns = %v", cfg.DNS)
	}
}

func TestRenderPreservesComments(t *testing.T) {
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	out := string(f.Render())
	for _, want := range []string{
		"# This file describes the network interfaces available on your system",
		"source /etc/network/interfaces.d/*",
		"# dns-* options are implemented by the resolvconf package, if installed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("после рендера потеряна строка %q\n%s", want, out)
		}
	}
}

func TestSetUpdatesAddress(t *testing.T) {
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	err = f.Set(IfaceConfig{
		Name: "ens224", Family: "inet", Method: "static",
		AllowHotplug: true,
		Address:      "10.0.0.5/24",
		Gateway:      "10.0.0.1",
		DNS:          []string{"8.8.8.8"},
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	out := string(f.Render())
	if strings.Contains(out, "93.95.101.153") {
		t.Errorf("старый адрес остался:\n%s", out)
	}
	if !strings.Contains(out, "address 10.0.0.5/24") {
		t.Errorf("новый адрес не записан:\n%s", out)
	}
	if strings.Count(out, "iface ens224") != 1 {
		t.Errorf("stanza задублирована:\n%s", out)
	}
	if strings.Count(out, "allow-hotplug ens224") != 1 {
		t.Errorf("директива allow-hotplug задублирована:\n%s", out)
	}
	if !strings.Contains(out, "iface lo inet loopback") {
		t.Errorf("stanza lo потеряна:\n%s", out)
	}
}

func TestSetAppendsNew(t *testing.T) {
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	err = f.Set(IfaceConfig{
		Name: "eth0", Family: "inet", Method: "dhcp", Auto: true,
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	out := string(f.Render())
	if !strings.Contains(out, "auto eth0\niface eth0 inet dhcp") {
		t.Errorf("новая stanza не добавлена:\n%s", out)
	}
	// Повторное добавление не должно дублировать.
	if err := f.Set(IfaceConfig{Name: "eth0", Family: "inet", Method: "dhcp", Auto: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(f.Render()), "iface eth0") != 1 {
		t.Errorf("stanza задублирована:\n%s", f.Render())
	}
}

func TestDelete(t *testing.T) {
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Delete("ens224", "inet") {
		t.Fatal("Delete не нашёл stanza")
	}
	out := string(f.Render())
	if strings.Contains(out, "ens224") {
		t.Errorf("после удаления остались строки ens224:\n%s", out)
	}
	if !strings.Contains(out, "iface lo inet loopback") {
		t.Errorf("stanza lo потеряна:\n%s", out)
	}
	if f.Delete("ens224", "inet") {
		t.Error("повторный Delete должен вернуть false")
	}
}

func TestMultiNameDirective(t *testing.T) {
	src := "auto eth0 eth1\niface eth0 inet dhcp\niface eth1 inet dhcp\n"
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Get("eth0", "inet").Auto || !f.Get("eth1", "inet").Auto {
		t.Errorf("auto не распределён по stanza: %s", f.Render())
	}
	out := string(f.Render())
	if strings.Contains(out, "auto eth0 eth1") {
		t.Errorf("составная директива не нормализована:\n%s", out)
	}
	if !strings.Contains(out, "auto eth0") || !strings.Contains(out, "auto eth1") {
		t.Errorf("директивы auto не созданы:\n%s", out)
	}
}

func TestOrphanDirectiveKept(t *testing.T) {
	src := "auto eth0\n"
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(f.Render()), "auto eth0") {
		t.Errorf("директива без stanza потеряна:\n%s", f.Render())
	}
}

func TestLegacyNetmask(t *testing.T) {
	src := "iface eth0 inet static\n\taddress 192.0.2.5\n\tnetmask 255.255.255.0\n"
	f, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	cfg := ToConfig(f.Get("eth0", "inet"))
	if cfg.Address != "192.0.2.5/24" {
		t.Errorf("address = %q, ожидалось 192.0.2.5/24", cfg.Address)
	}
}

func TestValidateConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  IfaceConfig
		bad  bool
	}{
		{"корректный static", IfaceConfig{Name: "eth0", Family: "inet", Method: "static", Address: "192.0.2.1/24"}, false},
		{"пустое имя", IfaceConfig{Name: "", Method: "static", Address: "192.0.2.1/24"}, true},
		{"имя с пробелом", IfaceConfig{Name: "e th0", Method: "static", Address: "192.0.2.1/24"}, true},
		{"static без адреса", IfaceConfig{Name: "eth0", Method: "static"}, true},
		{"мусорный адрес", IfaceConfig{Name: "eth0", Method: "static", Address: "not-an-ip"}, true},
		{"чужой шлюз", IfaceConfig{Name: "eth0", Method: "static", Address: "192.0.2.1/24", Gateway: "fe80::1"}, true},
		{"мусорный DNS", IfaceConfig{Name: "eth0", Method: "dhcp", DNS: []string{"dns.local"}}, true},
		{"опция с переводом строки", IfaceConfig{Name: "eth0", Method: "dhcp", Extra: []Option{{Key: "mtu", Value: "1500\nrm -rf"}}}, true},
		{"недопустимый метод", IfaceConfig{Name: "eth0", Method: "evil"}, true},
	}
	for _, tc := range cases {
		err := ValidateConfig(tc.cfg)
		if tc.bad && err == nil {
			t.Errorf("%s: ожидалась ошибка", tc.name)
		}
		if !tc.bad && err != nil {
			t.Errorf("%s: неожиданная ошибка: %v", tc.name, err)
		}
	}
}

func TestRoundTripIdempotent(t *testing.T) {
	f1, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	rendered := f1.Render()
	f2, err := Parse(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if string(f2.Render()) != string(rendered) {
		t.Errorf("рендер не идемпотентен:\n--- первый:\n%s\n--- второй:\n%s", rendered, f2.Render())
	}
}
