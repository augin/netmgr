package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestFircCatalogListWithoutDaemon(t *testing.T) {
	e := newTestEnv(t)
	status, out := e.do("GET", "/api/firc/catalog", nil)
	if status != http.StatusOK {
		t.Fatalf("каталог: %d %v", status, out)
	}
	raw, _ := json.Marshal(out["catalog"])
	if !strings.Contains(string(raw), `"id":"anthropic"`) {
		t.Error("в каталоге нет пресета anthropic")
	}
}

func TestFircCatalogAddCreatesGroups(t *testing.T) {
	e := newTestEnv(t)
	var bodies []map[string]any
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/api/v1/groups" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			bodies = append(bodies, body)
			_, _ = w.Write([]byte(`{"id":"0a1b2c3d","name":"x"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	status, out := e.do("POST", "/api/firc/catalog/add",
		map[string]any{"ids": []string{"anthropic", "ads"}, "interface": "test1"})
	if status != http.StatusOK || out["created"] != float64(2) {
		t.Fatalf("добавление: %d %v", status, out)
	}
	if len(bodies) != 2 {
		t.Fatalf("запросов к firc: %d", len(bodies))
	}

	// Обычный сервис идёт через выбранный интерфейс.
	first := bodies[0]
	if first["name"] != "Anthropic / Claude" || first["interface"] != "test1" {
		t.Errorf("группа сервиса: %v", first["name"])
	}
	raw, _ := json.Marshal(first["rules"])
	if !strings.Contains(string(raw), `"rule":"claude.ai"`) || !strings.Contains(string(raw), `"type":"namespace"`) {
		t.Errorf("правила: %s", raw)
	}
	raw, _ = json.Marshal(first["lists"])
	if !strings.Contains(string(raw), "claude.srs") {
		t.Errorf("списки: %s", raw)
	}

	// Реклама блокируется, интерфейс не нужен.
	if bodies[1]["interface"] != "block" {
		t.Errorf("группа рекламы должна идти в block: %v", bodies[1]["interface"])
	}

	log, _ := e.srv.audit.Tail(10)
	if !strings.Contains(strings.Join(log, "\n"), "каталог") {
		t.Errorf("добавление из каталога не попало в журнал: %v", log)
	}
}

func TestFircCatalogAddValidation(t *testing.T) {
	e := newTestEnv(t)
	requests := 0
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write([]byte(`{"id":"0a1b2c3d"}`))
	})

	// Неизвестный сервис: ничего не создаётся.
	status, out := e.do("POST", "/api/firc/catalog/add",
		map[string]any{"ids": []string{"нет-такого"}, "interface": "test1"})
	if status != http.StatusBadRequest || requests != 0 {
		t.Errorf("неизвестный сервис: %d %v, запросов %d", status, out, requests)
	}

	// Пустой выбор.
	status, _ = e.do("POST", "/api/firc/catalog/add", map[string]any{"ids": []string{}})
	if status != http.StatusBadRequest {
		t.Errorf("пустой выбор: %d", status)
	}

	// Сервису через туннель нужен интерфейс.
	status, _ = e.do("POST", "/api/firc/catalog/add",
		map[string]any{"ids": []string{"anthropic"}, "interface": ""})
	if status != http.StatusBadRequest || requests != 0 {
		t.Errorf("без интерфейса: %d, запросов %d", status, requests)
	}

	// Только блокировка — интерфейс не нужен.
	status, out = e.do("POST", "/api/firc/catalog/add",
		map[string]any{"ids": []string{"ads"}, "interface": ""})
	if status != http.StatusOK || out["created"] != float64(1) || requests != 1 {
		t.Errorf("только блокировка: %d %v, запросов %d", status, out, requests)
	}
}
