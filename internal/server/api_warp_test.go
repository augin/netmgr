package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// mockWarpAPI подменяет API Cloudflare на поддельный сервер.
func mockWarpAPI(t *testing.T) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /reg", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "id-1", "token": "tok-1", "warp_enabled": true,
			"account": map[string]any{"account_type": "free"},
			"config": map[string]any{
				"peers":     []map[string]string{{"public_key": warp.WarpPeerPublicKey}},
				"interface": map[string]any{"addresses": map[string]string{"v4": "172.16.0.2"}},
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(warp.SetAPIBases(srv.URL, ""))
}

func TestWarpAccountLifecycle(t *testing.T) {
	e := newTestEnv(t)
	warp.FilePath = filepath.Join(e.dir, "warp.json")
	t.Cleanup(func() { warp.FilePath = "/var/lib/netmgr/warp.json" })
	mockWarpAPI(t)

	// Записи ещё нет.
	status, out := e.do("GET", "/api/warp/account", nil)
	if status != http.StatusOK {
		t.Fatalf("GET: %d %v", status, out)
	}
	if out["account"] != nil {
		t.Fatalf("до регистрации: %v", out)
	}

	// Регистрация.
	status, out = e.do("POST", "/api/warp/account", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("регистрация: %d %v", status, out)
	}
	acct := out["account"].(map[string]any)
	if acct["address_v4"] != "172.16.0.2/32" {
		t.Errorf("адрес: %v", acct["address_v4"])
	}
	// Приватный ключ и токен не должны попадать в ответ.
	for _, secret := range []string{"private_key", "token"} {
		if _, ok := acct[secret]; ok {
			t.Errorf("в ответе есть секрет %q", secret)
		}
	}

	// Конфиг скачивается и содержит ключ.
	status, _ = e.raw("GET", "/api/warp/conf", nil, false)
	if status != http.StatusOK {
		t.Fatalf("конфиг: %d", status)
	}
	_, body := e.raw("GET", "/api/warp/conf", nil, false)
	conf := string(body)
	if !strings.Contains(conf, "PrivateKey = ") ||
		!strings.Contains(conf, "Endpoint = engage.cloudflareclient.com:2408") {
		t.Errorf("конфиг неполный:\n%s", conf)
	}

	// Удаление.
	status, _ = e.do("DELETE", "/api/warp/account", nil)
	if status != http.StatusOK {
		t.Fatalf("удаление: %d", status)
	}
	_, out = e.do("GET", "/api/warp/account", nil)
	if out["account"] != nil {
		t.Errorf("после удаления запись осталась: %v", out)
	}
}

func TestWarpImportViaAPI(t *testing.T) {
	e := newTestEnv(t)
	warp.FilePath = filepath.Join(e.dir, "warp.json")
	t.Cleanup(func() { warp.FilePath = "/var/lib/netmgr/warp.json" })

	priv, _, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	text := "[Interface]\nPrivateKey = " + priv + "\nAddress = 172.16.0.9/32\n\n" +
		"[Peer]\nPublicKey = " + warp.WarpPeerPublicKey + "\nAllowedIPs = 0.0.0.0/0\n" +
		"Endpoint = 162.159.192.9:2408\n"
	status, out := e.do("POST", "/api/warp/account", map[string]any{"import": text})
	if status != http.StatusOK {
		t.Fatalf("импорт: %d %v", status, out)
	}
	acct := out["account"].(map[string]any)
	if acct["imported"] != true || acct["address_v4"] != "172.16.0.9/32" {
		t.Errorf("импорт: %v", acct)
	}
	if acct["endpoint"] != "162.159.192.9:2408" {
		t.Errorf("endpoint: %v", acct["endpoint"])
	}
}

// TestWarpTunnelAndConf — туннель WARP создаётся с обфускацией
// (junk + I1–I5, заголовки штатные), конфиг содержит параметры
// обфускации и поддерживает endpoint узла.
func TestWarpTunnelAndConf(t *testing.T) {
	e := newTestEnv(t)
	warp.FilePath = filepath.Join(e.dir, "warp.json")
	t.Cleanup(func() { warp.FilePath = "/var/lib/netmgr/warp.json" })
	mockWarpAPI(t)

	// Регистрация даёт обфускацию по умолчанию.
	if status, out := e.do("POST", "/api/warp/account", map[string]any{}); status != http.StatusOK {
		t.Fatalf("регистрация: %d %v", status, out)
	}

	// Туннель: awg (обфускация есть), endpoint узла, штатные заголовки.
	status, out := e.do("POST", "/api/warp/tunnel",
		map[string]any{"endpoint": "188.114.96.8:2408"})
	if status != http.StatusOK {
		t.Fatalf("туннель: %d %v", status, out)
	}
	if out["kind"] != "awg" {
		t.Errorf("вид туннеля: %v, ожидался awg", out["kind"])
	}
	tun := out["tunnel"].(map[string]any)
	if tun["id"] != "warp0" {
		t.Errorf("имя туннеля: %v", tun["id"])
	}
	// Table = off — иначе wg-quick перехватил бы маршрут по умолчанию.
	if tun["table"] != "off" {
		t.Errorf("таблица маршрутов: %v, ожидалась off", tun["table"])
	}
	peers := tun["peers"].([]any)
	peer := peers[0].(map[string]any)
	if peer["endpoint"] != "188.114.96.8:2408" {
		t.Errorf("endpoint пира: %v", peer["endpoint"])
	}
	amn := tun["amnezia"].(map[string]any)
	if amn["jc"].(float64) < 1 {
		t.Errorf("Jc не задан: %v", amn["jc"])
	}
	if amn["h1"].(float64) != 1 || amn["h4"].(float64) != 4 {
		t.Errorf("заголовки должны быть штатными: H1=%v H4=%v", amn["h1"], amn["h4"])
	}
	if s, _ := amn["i1"].(string); s == "" {
		t.Errorf("сигнатура I1 не попала в туннель: %v", amn)
	}

	// Список отдаёт версию конфига AWG (как vb в awg-manager).
	_, list := e.do("GET", "/api/vpn/awg", nil)
	items := list["tunnels"].([]any)
	found := false
	for _, it := range items {
		m := it.(map[string]any)
		if m["awg_version"] == "AWG 1.5" {
			found = true
		}
	}
	if !found {
		t.Errorf("awg_version=AWG 1.5 не найден в списке")
	}

	// Активная обфускация меняется через PUT и попадает в конфиг.
	status, out = e.do("PUT", "/api/warp/account", map[string]any{
		"obfs": map[string]any{"jc": 7, "jmin": 50, "jmax": 150,
			"profile": "stun", "domain": ""}})
	if status != http.StatusOK {
		t.Fatalf("PUT obfs: %d %v", status, out)
	}
	acct := out["account"].(map[string]any)
	got := acct["obfs"].(map[string]any)
	if got["jc"].(float64) != 7 || got["profile"] != "stun" {
		t.Errorf("активная обфускация: %v", got)
	}
	_, confBody := e.raw("GET", "/api/warp/conf", nil, false)
	if !strings.Contains(string(confBody), "Jc = 7") {
		t.Errorf("конфиг не обновился:\n%s", confBody)
	}
	// Сохранение параметров само по себе туннель НЕ меняет: новая
	// обфускация применяется к туннелю только по «Подменить».
	tunFile, err := vpn.Read(vpn.KindAWG, "warp0")
	if err != nil {
		t.Fatal(err)
	}
	if tunFile.Amnezia != nil && tunFile.Amnezia.Jc == 7 {
		t.Errorf("сохранение obfs автоматически изменило туннель: %+v", tunFile.Amnezia)
	}

	// «Подменить»: endpoint + активная обфускация (jc 7, stun).
	status, out = e.do("POST", "/api/warp/tunnel/swap", map[string]any{
		"kind": "awg", "id": "warp0", "endpoint": "162.159.192.1:2408"})
	if status != http.StatusOK {
		t.Fatalf("подмена: %d %v", status, out)
	}
	tunFile, err = vpn.Read(vpn.KindAWG, "warp0")
	if err != nil {
		t.Fatal(err)
	}
	if tunFile.Amnezia == nil || tunFile.Amnezia.Jc != 7 || tunFile.Amnezia.Jmin != 50 {
		t.Errorf("подмена не применила активную обфускацию: %+v", tunFile.Amnezia)
	}
	if tunFile.Peers[0].Endpoint != "162.159.192.1:2408" {
		t.Errorf("подмена не изменила endpoint: %s", tunFile.Peers[0].Endpoint)
	}
	if tunFile.Peers[0].PublicKey != "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" {
		t.Errorf("ключ пира изменён: %s", tunFile.Peers[0].PublicKey)
	}

	// Некорректная обфускация — отказ.
	if status, _ := e.do("PUT", "/api/warp/account", map[string]any{
		"obfs": map[string]any{"jc": 300, "jmin": 50, "jmax": 150}}); status != http.StatusBadRequest {
		t.Errorf("Jc=300 принят: %d", status)
	}

	// Название — по коду дата-центра из trace.
	status, out = e.do("POST", "/api/warp/tunnel",
		map[string]any{"endpoint": "162.159.195.1:2408", "loc": "ARN"})
	if status != http.StatusOK {
		t.Fatalf("второй туннель: %d %v", status, out)
	}
	if name := out["tunnel"].(map[string]any)["name"]; name != "WARP ARN" {
		t.Errorf("название: %v, ожидалось WARP ARN", name)
	}

	// Конфиг клиента: обфускация и свой endpoint.
	_, body := e.raw("GET", "/api/warp/conf?endpoint=1.2.3.4:500", nil, false)
	conf := string(body)
	for _, want := range []string{"Jc = ", "Jmin = ", "Jmax = ", "I1 = ",
		"Endpoint = 1.2.3.4:500"} {
		if !strings.Contains(conf, want) {
			t.Errorf("нет %q в конфиге:\n%s", want, conf)
		}
	}
}
