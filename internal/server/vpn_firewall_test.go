package server

import (
	"net/http"
	"testing"
)

// filterRule возвращает правило файрвола по имени из применённых правил.
func (e *testEnv) filterRuleByName(name string) (map[string]any, bool) {
	e.t.Helper()
	status, out := e.do("GET", "/api/firewall/filter", nil)
	if status != http.StatusOK {
		e.t.Fatalf("правила: %d %v", status, out)
	}
	rules, _ := out["filter"].(map[string]any)["rules"].([]any)
	for _, item := range rules {
		r, _ := item.(map[string]any)
		if r["name"] == name {
			return r, true
		}
	}
	return nil, false
}

func TestVPNServerFirewallRule(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	// Создание сервера сразу добавляет разрешающее правило.
	rule, ok := e.filterRuleByName("VPN-сервер «Тест srv1»")
	if !ok {
		t.Fatal("правило подключения сервера не создано")
	}
	if rule["direction"] != "input" || rule["action"] != "accept" ||
		rule["protocol"] != "udp" || rule["dst_port_from"] != float64(51820) {
		t.Errorf("правило: %v", rule)
	}
	if rule["enabled"] == true {
		t.Errorf("сервер не запущен — правило должно быть выключено: %v", rule)
	}

	// Порт и имя следуют за сервером.
	if status, out := updateServer(e, "srv1", map[string]any{"listen_port": 51821, "name": "Офис"}); status != http.StatusOK {
		t.Fatalf("изменение сервера: %d %v", status, out)
	}
	if _, ok := e.filterRuleByName("VPN-сервер «Тест srv1»"); ok {
		t.Error("старое имя правила осталось")
	}
	rule, ok = e.filterRuleByName("VPN-сервер «Офис»")
	if !ok {
		t.Fatal("правило не переименовано")
	}
	if rule["dst_port_from"] != float64(51821) {
		t.Errorf("порт правила не обновился: %v", rule)
	}

	// Повторная синхронизация не плодит правила.
	if err := e.srv.SyncVPNServerRules(); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.SyncVPNServerRules(); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.filterRuleByName("VPN-сервер «Офис»"); !ok {
		t.Error("правило потерялось после синхронизации")
	}

	// Удаление сервера убирает правило.
	if status, _ := e.do("DELETE", "/api/vpn/wireguard/srv1", nil); status != http.StatusOK {
		t.Fatalf("удаление сервера: %d", status)
	}
	if _, ok := e.filterRuleByName("VPN-сервер «Офис»"); ok {
		t.Error("правило осталось после удаления сервера")
	}
}

func TestVPNServerFirewallKeepsUserRules(t *testing.T) {
	e := newTestEnv(t)
	status, out := e.do("PUT", "/api/firewall/filter", map[string]any{
		"input_policy": "accept", "forward_policy": "accept", "output_policy": "accept",
		"rules": []map[string]any{{
			"id": "fr-1", "name": "SSH", "enabled": true, "direction": "input",
			"action": "accept", "protocol": "tcp", "dst_port_op": "eq", "dst_port_from": 22,
		}},
	})
	if status != http.StatusOK {
		t.Fatalf("правило пользователя: %d %v", status, out)
	}
	createWGServer(t, e, "srv1")
	rule, ok := e.filterRuleByName("SSH")
	if !ok || rule["enabled"] != true {
		t.Errorf("правило пользователя пострадало: %v", rule)
	}
}
