package vpn

import (
	"strings"
	"testing"
)

const sampleWG = `# Описание: Домашний VPN
[Interface]
Address = 10.7.0.2/24
PrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
ListenPort = 51820
DNS = 1.1.1.1, 8.8.8.8
MTU = 1420
PostUp = echo hello

[Peer]
PublicKey = 8K9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
PresharedKey = 2K9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`

const sampleAWG = `[Interface]
Address = 10.7.0.2/24
PrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = 8K9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
AllowedIPs = 10.7.0.0/24
Endpoint = 203.0.113.5:443
`

func TestParseWG(t *testing.T) {
	tun, err := Parse(sampleWG)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if tun.Name != "Домашний VPN" {
		t.Errorf("описание: %q", tun.Name)
	}
	if tun.Address != "10.7.0.2/24" || tun.ListenPort != 51820 || tun.MTU != 1420 {
		t.Errorf("поля интерфейса: %+v", tun)
	}
	if tun.DNS != "1.1.1.1, 8.8.8.8" {
		t.Errorf("dns: %q", tun.DNS)
	}
	if len(tun.Extra) != 1 || tun.Extra[0].Key != "PostUp" {
		t.Errorf("дополнительные строки потеряны: %+v", tun.Extra)
	}
	if len(tun.Peers) != 1 {
		t.Fatalf("ожидался 1 пир, получено %d", len(tun.Peers))
	}
	p := tun.Peers[0]
	if p.Endpoint != "vpn.example.com:51820" || p.Keepalive != 25 {
		t.Errorf("пир: %+v", p)
	}
	if p.AllowedIPs != "0.0.0.0/0, ::/0" {
		t.Errorf("allowed ips: %q", p.AllowedIPs)
	}
}

func TestParseAWG(t *testing.T) {
	tun, err := Parse(sampleAWG)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if tun.Amnezia == nil {
		t.Fatal("параметры AmneziaWG не разобраны")
	}
	a := tun.Amnezia
	if a.Jc != 4 || a.Jmin != 40 || a.Jmax != 70 || a.H4 != 4 {
		t.Errorf("параметры обфускации: %+v", a)
	}
}

func TestRenderRoundTrip(t *testing.T) {
	for _, src := range []string{sampleWG, sampleAWG} {
		tun, err := Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(string(tun.Render()))
		if err != nil {
			t.Fatal(err)
		}
		if string(back.Render()) != string(tun.Render()) {
			t.Errorf("round-trip изменил конфигурацию:\n%s\n---\n%s", tun.Render(), back.Render())
		}
	}
}

func TestValidate(t *testing.T) {
	base := func() *Tunnel {
		return &Tunnel{
			ID:      "wg0",
			Address: "10.7.0.2/24",
			Peers: []Peer{{
				PublicKey:  "8K9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=",
				AllowedIPs: "0.0.0.0/0",
				Endpoint:   "vpn.example.com:51820",
			}},
		}
	}
	if err := base().Validate(KindWireGuard); err != nil {
		t.Errorf("корректная конфигурация отклонена: %v", err)
	}

	// Сервер с ListenPort допустим без пиров (клиенты добавляются позже).
	srv := base()
	srv.Peers = nil
	srv.ListenPort = 51820
	if err := srv.Validate(KindWireGuard); err != nil {
		t.Errorf("сервер без пиров отклонён: %v", err)
	}

	bad := []func(*Tunnel){
		func(tun *Tunnel) { tun.ID = "плохое имя" },
		func(tun *Tunnel) { tun.Address = "не адрес" },
		func(tun *Tunnel) { tun.PrivateKey = "not-base64-32-bytes" },
		func(tun *Tunnel) { tun.MTU = 100 },
		func(tun *Tunnel) { tun.DNS = "dns.local" },
		func(tun *Tunnel) { tun.Peers = nil },
		func(tun *Tunnel) { tun.Peers[0].PublicKey = "AAAA" },
		func(tun *Tunnel) { tun.Peers[0].AllowedIPs = "0.0.0.0" },
		func(tun *Tunnel) { tun.Peers[0].Endpoint = "без-порта" },
		func(tun *Tunnel) { tun.Peers[0].Endpoint = "host:99999" },
	}
	for i, mutate := range bad {
		tun := base()
		mutate(tun)
		if err := tun.Validate(KindWireGuard); err == nil {
			t.Errorf("случай %d должен быть отклонён", i)
		}
	}

	// Параметры обфускации: Jmin больше Jmax.
	awg := base()
	awg.Amnezia = &AmneziaParams{Jc: 4, Jmin: 70, Jmax: 40}
	if err := awg.Validate(KindAWG); err == nil {
		t.Error("Jmin > Jmax должен быть отклонён")
	}
}

func TestTableField(t *testing.T) {
	conf := "[Interface]\nAddress = 172.16.6.3/32\nPrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=\nTable = off\n"
	tun, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if tun.Table != "off" {
		t.Errorf("Table = %q, ожидалось off", tun.Table)
	}
	if !strings.Contains(string(tun.Render()), "Table = off") {
		t.Errorf("Table не записался в конфигурацию:\n%s", tun.Render())
	}

	// Валидация значений.
	tun.Table = "авто"
	if err := tun.Validate(KindWireGuard); err == nil {
		t.Error("некорректная таблица маршрутов должна отклоняться")
	}
	tun.Table = "51820"
	tun.ID = "wg0"
	tun.Address = "172.16.6.3/32"
	tun.Peers = []Peer{{
		PublicKey:  "8K9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=",
		AllowedIPs: "0.0.0.0/0",
	}}
	if err := tun.Validate(KindWireGuard); err != nil {
		t.Errorf("номер таблицы должен приниматься: %v", err)
	}
}

func TestKeys(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if priv == pub || len(priv) != 44 {
		t.Errorf("некорректная пара ключей: %q %q", priv, pub)
	}
	derived, err := PublicFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if derived != pub {
		t.Error("публичный ключ не совпадает с выведенным из приватного")
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateKey(psk); err != nil {
		t.Errorf("preshared key: %v", err)
	}
	if !strings.HasSuffix(priv, "=") {
		t.Errorf("ключ должен быть в стандартном base64: %q", priv)
	}
}

func TestParseDump(t *testing.T) {
	dump := "privkey\tpubkey\t51820\t0\n" +
		"aaaaaaaa\t(none)\t185.18.6.47:51234\t10.0.0.2/32\t1700000000\t123\t456\t25\n"
	st := parseDump([]byte(dump))
	if !st.Up || st.ListenPort != 51820 {
		t.Errorf("состояние интерфейса: %+v", st)
	}
	if len(st.Peers) != 1 {
		t.Fatalf("пиров: %d", len(st.Peers))
	}
	// Endpoint пира — адрес, с которого клиент подключился.
	if st.Peers[0].Endpoint != "185.18.6.47:51234" {
		t.Errorf("endpoint пира: %q", st.Peers[0].Endpoint)
	}
	if st.Peers[0].LastHandshake != 1700000000 || st.Peers[0].Rx != 123 || st.Peers[0].Tx != 456 {
		t.Errorf("состояние пира: %+v", st.Peers[0])
	}
}
