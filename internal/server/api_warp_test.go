package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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
