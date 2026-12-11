package server

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestEgressLifecycle(t *testing.T) {
	e := newTestEnv(t)

	// Создание.
	status, rule := e.do("POST", "/api/egress", map[string]any{
		"name": "Сервер 1С", "source": "10.1.0.5", "address": "203.0.113.7", "enabled": true,
	})
	if status != http.StatusOK {
		t.Fatalf("создание: %d %v", status, rule)
	}
	id, _ := rule["id"].(string)
	if id == "" || rule["source"] != "10.1.0.5" || rule["address"] != "203.0.113.7" {
		t.Errorf("правило: %v", rule)
	}

	// Список.
	status, out := e.do("GET", "/api/egress", nil)
	if status != http.StatusOK {
		t.Fatalf("список: %d %v", status, out)
	}
	raw, _ := json.Marshal(out["egress"])
	if !strings.Contains(string(raw), "203.0.113.7") {
		t.Errorf("правило не в списке: %v", out)
	}

	// Повтор внутреннего адреса отклоняется.
	status, out = e.do("POST", "/api/egress", map[string]any{
		"source": "10.1.0.5/32", "address": "203.0.113.8", "enabled": true,
	})
	if status != http.StatusBadRequest || !strings.Contains(out["error"].(string), "уже настроен") {
		t.Errorf("повтор: %d %v", status, out)
	}

	// Мусор отклоняется.
	status, _ = e.do("POST", "/api/egress", map[string]any{
		"source": "офис", "address": "203.0.113.7",
	})
	if status != http.StatusBadRequest {
		t.Errorf("мусор: %d", status)
	}

	// Изменение: новый адрес и выключение.
	status, rule = e.do("PUT", "/api/egress/"+id, map[string]any{
		"name": "Сервер 1С", "source": "10.1.0.5", "address": "203.0.113.9", "enabled": true,
	})
	if status != http.StatusOK || rule["address"] != "203.0.113.9" || rule["enabled"] != true {
		t.Errorf("изменение: %d %v", status, rule)
	}

	// Включённое правило легло в применяемые правила nftables.
	if rules, err := os.ReadFile(e.dir + "/rules.nft"); err == nil &&
		!strings.Contains(string(rules), "snat to 203.0.113.9") {
		t.Errorf("нет правила snat в nftables:\n%s", rules)
	}

	// Выключенное правило уходит из правил.
	if status, _ = e.do("PUT", "/api/egress/"+id, map[string]any{
		"name": "Сервер 1С", "source": "10.1.0.5", "address": "203.0.113.9", "enabled": false,
	}); status != http.StatusOK {
		t.Fatalf("выключение: %d", status)
	}
	if rules, err := os.ReadFile(e.dir + "/rules.nft"); err == nil &&
		strings.Contains(string(rules), "203.0.113.9") {
		t.Error("выключенное правило осталось в nftables")
	}

	// Удаление.
	status, _ = e.do("DELETE", "/api/egress/"+id, nil)
	if status != http.StatusOK {
		t.Errorf("удаление: %d", status)
	}
	status, _ = e.do("DELETE", "/api/egress/"+id, nil)
	if status != http.StatusNotFound {
		t.Errorf("повторное удаление: %d", status)
	}

	log, _ := e.srv.audit.Tail(10)
	if !strings.Contains(strings.Join(log, "\n"), "egress.create") ||
		!strings.Contains(strings.Join(log, "\n"), "egress.delete") {
		t.Errorf("действия не попали в журнал: %v", log)
	}
}
