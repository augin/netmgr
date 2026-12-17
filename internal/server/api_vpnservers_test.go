package server

import (
	"strings"
	"testing"

	"netmgr/internal/config"
	"netmgr/internal/vpn"
)

func TestV4Subnet(t *testing.T) {
	cases := map[string]string{
		"172.16.6.1/24":               "172.16.6.0/24",
		"10.0.0.5/30, 2001:db8::1/64": "10.0.0.4/30",
		"2001:db8::1/64":              "",
		"":                            "",
		"мусор":                       "",
	}
	for in, want := range cases {
		if got := v4Subnet(in); got != want {
			t.Errorf("v4Subnet(%q) = %q, ожидалось %q", in, got, want)
		}
	}
}

func TestNextClientIP(t *testing.T) {
	tun := &vpn.Tunnel{Address: "192.0.2.1/29"} // хосты .1—.6
	ip, err := nextClientIP(tun, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ip != "192.0.2.2" {
		t.Errorf("первый свободный: %q, ожидалось 192.0.2.2", ip)
	}

	tun.Peers = []vpn.Peer{
		{AllowedIPs: "192.0.2.2/32"},
		{AllowedIPs: "192.0.2.3/32, 198.51.100.0/24"},
	}
	ip, err = nextClientIP(tun, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ip != "192.0.2.4" {
		t.Errorf("после занятых: %q, ожидалось 192.0.2.4", ip)
	}

	// Все адреса заняты — ошибка.
	tun.Peers = nil
	for _, last := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"} {
		tun.Peers = append(tun.Peers, vpn.Peer{AllowedIPs: last + "/32"})
	}
	if _, err := nextClientIP(tun, nil); err == nil {
		t.Error("ожидалась ошибка «нет свободных адресов»")
	}
}

func TestClientConf(t *testing.T) {
	serverPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tun := &vpn.Tunnel{
		ID: "srv1", Address: "192.0.2.1/24",
		PrivateKey: serverPriv, ListenPort: 51820, MTU: 1324,
	}
	peer := vpn.Peer{PublicKey: "PUB", AllowedIPs: "192.0.2.2/32"}
	mc := config.VPNClientMeta{Name: "phone", PrivateKey: clientPriv}

	conf, err := clientConf(tun, peer, mc, false, "vpn.example.com", false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Interface]",
		"PrivateKey = " + clientPriv,
		"Address = 192.0.2.2/24",
		"MTU = 1324",
		"[Peer]",
		"Endpoint = vpn.example.com:51820",
		"AllowedIPs = 192.0.2.0/24",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("нет %q в .conf:\n%s", want, conf)
		}
	}

	// С NAT клиент получает полный туннель.
	confNat, err := clientConf(tun, peer, mc, true, "vpn.example.com", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(confNat, "AllowedIPs = 0.0.0.0/0") {
		t.Errorf("NAT-конфиг без полного туннеля:\n%s", confNat)
	}
}

func TestClientSegRoundTrip(t *testing.T) {
	pub := "abc+def/ghi=="
	seg := clientSeg(pub)
	if strings.ContainsAny(seg, "+/=") {
		t.Errorf("сегмент не url-safe: %q", seg)
	}
	back, err := segToClientPublic(seg)
	if err != nil {
		t.Fatal(err)
	}
	if back != pub {
		t.Errorf("round-trip: %q != %q", back, pub)
	}
	if _, err := segToClientPublic("не-б64!"); err == nil {
		t.Error("ожидалась ошибка на мусорном сегменте")
	}
}

func TestResolveEndpoint(t *testing.T) {
	// Явный Endpoint имеет приоритет.
	if got, err := resolveEndpoint("vpn.example.com", "1.2.3.4"); err != nil || got != "vpn.example.com" {
		t.Errorf("явный хост: %q, %v", got, err)
	}
	// Без хоста — внешний IP.
	if got, err := resolveEndpoint("", "93.95.101.153"); err != nil || got != "93.95.101.153" {
		t.Errorf("подстановка IP: %q, %v", got, err)
	}
	// Ничего нет — ошибка.
	if _, err := resolveEndpoint("  ", ""); err == nil {
		t.Error("ожидалась ошибка без хоста и без внешнего IP")
	}
}

func TestClientConfDomainRouting(t *testing.T) {
	serverPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tun := &vpn.Tunnel{ID: "nwg1", Name: "Тест", PrivateKey: serverPriv,
		Address: "172.19.6.1/24", ListenPort: 51820}
	peer := vpn.Peer{PublicKey: "PUB", AllowedIPs: "172.19.6.2/32"}
	mc := config.VPNClientMeta{Name: "Клиент", PrivateKey: clientPriv}

	// Без маршрутизации по доменам: DNS и MTU всё равно есть, пула fake-ip нет.
	conf, err := clientConf(tun, peer, mc, false, "vpn.example.com", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, "DNS = 172.19.6.1") || !strings.Contains(conf, "MTU = 1376") {
		t.Errorf("нет DNS или MTU по умолчанию:\n%s", conf)
	}
	if strings.Contains(conf, "198.18.0.0/15") {
		t.Errorf("без опции появился пул fake-ip:\n%s", conf)
	}

	// С маршрутизацией по доменам: DNS роутера и маршрут на пул fake-ip.
	conf, err = clientConf(tun, peer, mc, false, "vpn.example.com", true, "198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, "DNS = 172.19.6.1") {
		t.Errorf("нет DNS роутера:\n%s", conf)
	}
	if !strings.Contains(conf, "AllowedIPs = 172.19.6.0/24, 198.18.0.0/15") {
		t.Errorf("нет маршрута на пул fake-ip:\n%s", conf)
	}

	// При полном туннеле (NAT) маршрут на пул избыточен.
	conf, err = clientConf(tun, peer, mc, true, "vpn.example.com", true, "198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, "AllowedIPs = 0.0.0.0/0") || strings.Contains(conf, "198.18.0.0/15") {
		t.Errorf("полный туннель должен покрывать пул:\n%s", conf)
	}
}

func TestClientConfWithSignaturePackets(t *testing.T) {
	serverPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tun := &vpn.Tunnel{
		ID: "awg1", Address: "192.0.2.1/24", PrivateKey: serverPriv,
		ListenPort: 51820,
		Amnezia: &vpn.AmneziaParams{
			Jc: 4, Jmin: 40, Jmax: 80, S1: 15, S2: 20,
			H1: 100, H2: 200, H3: 300, H4: 400,
			I1: "<b 0x0102><r 8>", I3: "<b 0xdeadbeef>",
		},
	}
	peer := vpn.Peer{PublicKey: "PUB", AllowedIPs: "192.0.2.2/32"}
	mc := config.VPNClientMeta{Name: "tel", PrivateKey: clientPriv}
	conf, err := clientConf(tun, peer, mc, false, "vpn.example.com", false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Jc = 4", "Jmin = 40", "Jmax = 80", "S1 = 15", "S2 = 20",
		"H1 = 100", "H2 = 200", "H3 = 300", "H4 = 400",
		"I1 = <b 0x0102><r 8>", "I3 = <b 0xdeadbeef>",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("нет %q в .conf:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "I2 = ") || strings.Contains(conf, "I4 = ") {
		t.Errorf("пустые I-пакеты не должны писаться:\n%s", conf)
	}
}
