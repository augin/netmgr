package vpn

import (
	"strings"
	"testing"
)

const mixedConf = `# Описание: sabintgtw
[Interface]
Address = 172.16.6.3/32, fd00::ac10:603/128
PrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=
DNS = 192.168.1.250
MTU = 1324
PostUp = ip -6 route add fd00::/64 dev %i
PostUp = ip route add 10.0.0.0/8 dev %i
PreDown = ip -6 route del fd00::/64 dev %i

[Peer]
PublicKey = zoVmUYulMzfkJx9g07Bn8UJexfOUeTXAQEGrxF5S2WE=
AllowedIPs = 0.0.0.0/0, fd00::/64
Endpoint = vpn.example.com:41495
PersistentKeepalive = 25
`

func TestFilterIPv4(t *testing.T) {
	filtered, skipped := sanitizeConfig(mixedConf, true, false)

	if strings.Contains(filtered, "fd00::") {
		t.Errorf("адреса и сети IPv6 остались в конфигурации:\n%s", filtered)
	}
	for _, want := range []string{
		"Address = 172.16.6.3/32",
		"AllowedIPs = 0.0.0.0/0",
		"PostUp = ip route add 10.0.0.0/8 dev %i",
		"PrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=",
		"DNS = 192.168.1.250",
		"# Описание: sabintgtw",
		"Endpoint = vpn.example.com:41495",
	} {
		if !strings.Contains(filtered, want) {
			t.Errorf("потеряна строка %q\n%s", want, filtered)
		}
	}
	// Команды ip -6 должны быть пропущены, обычные — сохранены.
	if strings.Contains(filtered, "ip -6") {
		t.Errorf("команды ip -6 остались:\n%s", filtered)
	}
	if len(skipped) != 4 {
		t.Errorf("ожидалось 4 пропущенных действия, получено %d: %v", len(skipped), skipped)
	}
}

func TestFilterIPv4PureIPv6AddressLine(t *testing.T) {
	conf := "[Interface]\nAddress = fd00::ac10:603/128\nPrivateKey = 4G9g3yF1sB3pKqB0oQx3vJm1rT5uN8wZ0aB6cD2eF4g=\n"
	filtered, skipped := sanitizeConfig(conf, true, false)
	if strings.Contains(filtered, "Address") {
		t.Errorf("строка Address из одного IPv6 должна быть убрана:\n%s", filtered)
	}
	if len(skipped) != 1 {
		t.Errorf("skipped: %v", skipped)
	}
}

func TestFilterIPv4KeepsIPv4Only(t *testing.T) {
	conf := "[Interface]\nAddress = 172.16.6.3/32\n\n[Peer]\nAllowedIPs = 10.0.0.0/8\n"
	filtered, skipped := sanitizeConfig(conf, true, false)
	if len(skipped) != 0 {
		t.Errorf("в IPv4-конфигурации нечего пропускать: %v", skipped)
	}
	if filtered != conf {
		t.Errorf("IPv4-конфигурация изменилась:\n%s", filtered)
	}
}

func TestSanitizeDNS(t *testing.T) {
	conf := "[Interface]\nAddress = 172.16.6.3/32\nDNS = 192.168.1.250\nMTU = 1420\n"
	filtered, skipped := sanitizeConfig(conf, false, true)
	if strings.Contains(filtered, "DNS") {
		t.Errorf("DNS должен пропускаться без resolvconf:\n%s", filtered)
	}
	if !strings.Contains(filtered, "Address = 172.16.6.3/32") || !strings.Contains(filtered, "MTU = 1420") {
		t.Errorf("соседние строки потеряны:\n%s", filtered)
	}
	if len(skipped) != 1 {
		t.Errorf("skipped: %v", skipped)
	}

	// При доступном resolvconf DNS сохраняется.
	filtered2, skipped2 := sanitizeConfig(conf, false, false)
	if !strings.Contains(filtered2, "DNS = 192.168.1.250") || len(skipped2) != 0 {
		t.Errorf("DNS должен сохраняться: %q %v", filtered2, skipped2)
	}
}
