package server

import (
	"net/http"
	"strings"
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

// renderedRules возвращает применённые правила nftables.
func (e *testEnv) renderedRules() string {
	e.t.Helper()
	status, out := e.do("GET", "/api/firewall/filter", nil)
	if status != http.StatusOK {
		e.t.Fatalf("правила: %d %v", status, out)
	}
	rules, _ := out["rendered_rules"].(string)
	return rules
}

func TestVPNServerLANAccess(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	// Без выбранных сегментов клиентам закрыты частные сети,
	// собственная подсеть туннеля открыта всегда.
	rules := e.renderedRules()
	own := `iifname "srv1" ip daddr 192.0.2.0/24 accept comment "netmgr:vpn-lan-own"`
	deny := `iifname "srv1" ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } drop comment "netmgr:vpn-lan-deny"`
	if !strings.Contains(rules, own) {
		t.Errorf("нет правила собственной подсети:\n%s", rules)
	}
	if !strings.Contains(rules, deny) {
		t.Errorf("нет закрытия частных сетей:\n%s", rules)
	}
	if strings.Contains(rules, `iifname "srv1" ip daddr 10.1.0.0/24 accept`) {
		t.Error("сегмент не выбран — доступа в LAN быть не должно")
	}

	// Выбранный сегмент открывается.
	if status, out := updateServer(e, "srv1", map[string]any{
		"lan_access": []string{"10.1.0.0/24"},
	}); status != http.StatusOK {
		t.Fatalf("сегменты: %d %v", status, out)
	}
	rules = e.renderedRules()
	if !strings.Contains(rules, `iifname "srv1" ip daddr 10.1.0.0/24 accept comment "netmgr:vpn-lan"`) {
		t.Errorf("выбранный сегмент не открыт:\n%s", rules)
	}
	if !strings.Contains(rules, deny) {
		t.Error("закрытие частных сетей пропало после выбора сегмента")
	}

	// Удаление сервера убирает и эти правила.
	if status, _ := e.do("DELETE", "/api/vpn/wireguard/srv1", nil); status != http.StatusOK {
		t.Fatalf("удаление: %d", status)
	}
	if strings.Contains(e.renderedRules(), "netmgr:vpn-lan") {
		t.Error("правила доступа остались после удаления сервера")
	}
}

func TestVPNServerDomainRouting(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	// Без firc включить нельзя: DNS клиентов некому принимать.
	status, out := updateServer(e, "srv1", map[string]any{"domain_routing": true})
	if status != http.StatusBadRequest || !strings.Contains(out["error"].(string), "firc") {
		t.Errorf("включение без firc: %d %v", status, out)
	}

	// С firc — DNS клиентов уходит в его прокси.
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	if status, out := updateServer(e, "srv1", map[string]any{"domain_routing": true}); status != http.StatusOK {
		t.Fatalf("включение: %d %v", status, out)
	}
	rules := e.renderedRules()
	redirect := `iifname "srv1" meta l4proto { udp, tcp } th dport 53 redirect to :3553 comment "netmgr:vpn-dns"`
	accept := `iifname "srv1" meta l4proto { udp, tcp } th dport { 53, 3553 } accept comment "netmgr:vpn-dns"`
	if !strings.Contains(rules, redirect) {
		t.Errorf("нет перехвата DNS клиентов:\n%s", rules)
	}
	if !strings.Contains(rules, accept) {
		t.Errorf("нет приёма DNS-прокси:\n%s", rules)
	}

	// Выключение убирает перехват DNS; приём DNS-запросов остаётся —
	// клиенты должны разрешать домены и через собственный резолвер.
	if status, _ := updateServer(e, "srv1", map[string]any{"domain_routing": false}); status != http.StatusOK {
		t.Fatalf("выключение: %d", status)
	}
	rules = e.renderedRules()
	if strings.Contains(rules, "redirect to :3553") {
		t.Error("перехват DNS остался после выключения настройки")
	}
	if !strings.Contains(rules, accept) {
		t.Error("приём DNS клиентов должен работать всегда")
	}
}
