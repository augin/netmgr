package server

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// WARP-туннель, видимый автопилоту в списке целей.
func createTestWarpTunnel(t *testing.T, id, name, ep string) {
	t.Helper()
	priv, pub, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tun := &vpn.Tunnel{
		ID: id, Name: name, PrivateKey: priv, PublicKey: pub,
		Address: "172.16.0.2/32", Table: "off", MTU: 1280,
		Peers: []vpn.Peer{{PublicKey: peerPub, AllowedIPs: "0.0.0.0/0", Endpoint: ep}},
	}
	if err := tun.Save(vpn.KindAWG); err != nil {
		t.Fatal(err)
	}
}

func TestWarpAutopilotAPI(t *testing.T) {
	e := newTestEnv(t)
	createTestWarpTunnel(t, "warp0", "WARP HEL", "162.159.192.1:2408")
	createTestWarpTunnel(t, "awgclient", "Клиент", "192.0.2.1:51820")

	// GET: пустой конфиг и цель только WARP-туннель.
	status, out := e.do("GET", "/api/warp/autopilot", nil)
	if status != http.StatusOK {
		t.Fatalf("GET: %d %v", status, out)
	}
	targets, _ := out["targets"].([]any)
	if len(targets) != 1 {
		t.Fatalf("ожидался 1 WARP-туннель в targets: %v", targets)
	}
	if id := targets[0].(map[string]any)["id"]; id != "warp0" {
		t.Errorf("цель автопилота: %v", id)
	}
	cfg := out["config"].(map[string]any)
	if cfg["profile_mode"] != "single" {
		t.Errorf("режим по умолчанию: %v", cfg["profile_mode"])
	}

	// PUT: профиль сохраняется, id/имя/лимиты нормализуются.
	payload := map[string]any{"config": map[string]any{
		"profile_mode": "single", "auto_rename": true,
		"profiles": []any{map[string]any{
			"name": "Дом", "enabled": true,
			"target_kind": "awg", "target_id": "warp0",
			"check_interval_sec": 5, "fail_threshold": 0, "cooldown_sec": 999999,
			"filters": map[string]any{
				"protocol": "awg", "exclude_colos": []any{"dme", "DME", " led "},
				"allowed_countries": []any{"de"}, "max_rtt_ms": 250,
			},
		}},
	}}
	status, out = e.do("PUT", "/api/warp/autopilot", payload)
	if status != http.StatusOK {
		t.Fatalf("PUT: %d %v", status, out)
	}
	cfg = out["config"].(map[string]any)
	profs := cfg["profiles"].([]any)
	if len(profs) != 1 {
		t.Fatalf("профилей: %d", len(profs))
	}
	p := profs[0].(map[string]any)
	if p["id"] == "" || p["name"] != "Дом" || p["enabled"] != true {
		t.Errorf("профиль не нормализован: %v", p)
	}
	if p["check_interval_sec"].(float64) != 15 || p["fail_threshold"].(float64) != 2 ||
		p["cooldown_sec"].(float64) != 86400 {
		t.Errorf("лимиты профиля: %v", p)
	}
	flt := p["filters"].(map[string]any)
	excl := flt["exclude_colos"].([]any)
	if len(excl) != 2 || excl[0] != "DME" || excl[1] != "LED" ||
		flt["allowed_countries"].([]any)[0] != "DE" {
		t.Errorf("фильтры: %v", flt)
	}
	if cfg["active_profile_id"] != p["id"] {
		t.Errorf("активный профиль: %v", cfg["active_profile_id"])
	}
	watch, _ := out["watch"].([]any)
	if len(watch) != 1 || watch[0].(map[string]any)["state"] != warp.APIdle {
		t.Errorf("watch: %v", watch)
	}

	// Файл конфигурации создан (в temp-каталоге теста).
	raw, err := os.ReadFile(warp.AutopilotPath)
	if err != nil || !strings.Contains(string(raw), "Дом") {
		t.Errorf("конфиг не сохранён: %v %q", err, string(raw))
	}

	// Сброс статистики и истории не ломают состояние.
	if status, out = e.do("POST", "/api/warp/autopilot/stats/reset",
		map[string]any{"profile_id": p["id"]}); status != http.StatusOK {
		t.Fatalf("stats reset: %d %v", status, out)
	}
	if status, out = e.do("DELETE", "/api/warp/autopilot/history", nil); status != http.StatusOK {
		t.Fatalf("history clear: %d %v", status, out)
	}
	if err := os.Remove(warp.AutopilotPath); err != nil {
		t.Logf("cleanup: %v", err)
	}
}
