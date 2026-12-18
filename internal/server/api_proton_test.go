package server

import (
	"net/http"
	"strings"
	"testing"

	"netmgr/internal/vpn"
)

func TestProtonAPI(t *testing.T) {
	e := newTestEnv(t)
	priv, pub, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, srvPub1, _ := vpn.GenerateKeypair()
	_, srvPub2, _ := vpn.GenerateKeypair()
	conf := func(name, ep, spub string) string {
		return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n\n[Peer]\n# " + name +
			"\nPublicKey = " + spub + "\nEndpoint = " + ep + "\nAllowedIPs = 0.0.0.0/0\n"
	}

	// GET без аккаунта.
	status, out := e.do("GET", "/api/proton", nil)
	if status != http.StatusOK || out["account"] != nil {
		t.Fatalf("GET пустого Proton: %d %v", status, out)
	}

	// Импорт своих конфигов.
	status, out = e.do("POST", "/api/proton/import", map[string]any{
		"confs": []string{
			conf("NL-FREE#1", "192.0.2.10:51820", srvPub1),
			conf("DE-FREE#2", "192.0.2.20:51820", srvPub2),
		},
	})
	if status != http.StatusOK {
		t.Fatalf("импорт Proton: %d %v", status, out)
	}
	acct := out["account"].(map[string]any)
	if acct["source"] != "custom" || acct["public_key"] != pub {
		t.Errorf("аккаунт Proton: %v", acct)
	}
	if servers := acct["servers"].([]any); len(servers) != 2 {
		t.Errorf("серверов: %d", len(servers))
	}
	_, rawb := e.raw("GET", "/api/proton", nil, false)
	raw := string(rawb)
	if strings.Contains(raw, "private_key") || strings.Contains(raw, "secrets") || strings.Contains(raw, priv) {
		t.Error("секреты Proton попали в API")
	}

	// Туннель на ключе Proton виден в списке и мешает удалить аккаунт.
	tun := &vpn.Tunnel{
		ID: "proton0", Name: "ProtonVPN", Address: "10.2.0.2/32", Table: "off", MTU: 1280,
		PrivateKey: priv, PublicKey: pub,
		Peers: []vpn.Peer{{PublicKey: srvPub1, AllowedIPs: "0.0.0.0/0", Endpoint: "192.0.2.10:51820", Keepalive: 25}},
	}
	if err := tun.Save(vpn.KindAWG); err != nil {
		t.Fatal(err)
	}
	status, out = e.do("GET", "/api/proton", nil)
	if status != http.StatusOK {
		t.Fatalf("GET Proton: %d", status)
	}
	tv, _ := out["tunnel"].(map[string]any)
	if tv == nil || tv["id"] != "proton0" || tv["endpoint"] != "192.0.2.10:51820" {
		t.Errorf("туннель Proton в ответе: %v", tv)
	}
	if status, _ = e.do("POST", "/api/proton/delete", map[string]any{}); status != http.StatusBadRequest {
		t.Errorf("удаление аккаунта при активном туннеле: %d", status)
	}

	// Переключение сервера существующего туннеля (туннель лежит — без ApplyLive).
	status, out = e.do("POST", "/api/proton/tunnel", map[string]any{"endpoint": "192.0.2.20:51820"})
	if status != http.StatusOK {
		t.Fatalf("переключение сервера Proton: %d %v", status, out)
	}
	got, err := vpn.Read(vpn.KindAWG, "proton0")
	if err != nil {
		t.Fatal(err)
	}
	if got.Peers[0].Endpoint != "192.0.2.20:51820" || got.Peers[0].PublicKey != srvPub2 {
		t.Errorf("сервер Proton не переключён: %+v", got.Peers[0])
	}
	// Автопилот видит Proton-туннель в целях.
	_, out = e.do("GET", "/api/warp/autopilot", nil)
	found := false
	for _, raw := range out["targets"].([]any) {
		m := raw.(map[string]any)
		if m["id"] == "proton0" && m["is_proton"] == true {
			found = true
		}
	}
	if !found {
		t.Errorf("proton0 не в targets автопилота: %v", out["targets"])
	}

	// После удаления туннеля аккаунт удаляется.
	_ = vpn.Delete(vpn.KindAWG, "proton0")
	if status, out = e.do("POST", "/api/proton/delete", map[string]any{}); status != http.StatusOK {
		t.Fatalf("удаление Proton: %d %v", status, out)
	}
}
