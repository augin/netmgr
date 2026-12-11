package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netmgr/internal/firc"
)

// fakeFircDaemon поднимает фейковый API firc на unix-сокете и подключает
// его к службе тестового окружения.
func fakeFircDaemon(t *testing.T, e *testEnv, h http.HandlerFunc) {
	t.Helper()
	sock := filepath.Join(e.dir, "fake-firc.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	e.srv.fircClient = firc.New(sock)
}

func TestFircUnavailableWithoutDaemon(t *testing.T) {
	e := newTestEnv(t)
	status, out := e.do("GET", "/api/firc/groups", nil)
	if status != http.StatusServiceUnavailable || !strings.Contains(out["error"].(string), "Дополнения") {
		t.Errorf("без firc: %d %v", status, out)
	}
	status, st := e.do("GET", "/api/firc/status", nil)
	if status != http.StatusOK || st["socket"] != false {
		t.Errorf("статус без firc: %d %v", status, st)
	}
}

func TestFircGroupsProxyAndAudit(t *testing.T) {
	e := newTestEnv(t)
	var lastBody map[string]any
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/groups":
			_, _ = w.Write([]byte(`{"groups":[{"id":"d663876a","name":"Example","interface":"test1"}]}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/groups":
			_ = json.NewDecoder(r.Body).Decode(&lastBody)
			if lastBody["interface"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"interface name is invalid","field":"interface"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"0a1b2c3d","name":"AI","interface":"nwg0"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	})

	status, out := e.do("GET", "/api/firc/groups", nil)
	if status != http.StatusOK || len(out["groups"].([]any)) != 1 {
		t.Fatalf("список групп: %d %v", status, out)
	}

	status, out = e.do("POST", "/api/firc/groups", map[string]any{"name": "AI", "interface": "nwg0", "enable": true})
	if status != http.StatusOK || out["id"] != "0a1b2c3d" {
		t.Fatalf("создание: %d %v", status, out)
	}
	if lastBody["name"] != "AI" {
		t.Errorf("тело не дошло до firc: %v", lastBody)
	}

	// Ошибка демона переходит в ответ с полем — форма подсветит поле.
	status, out = e.do("POST", "/api/firc/groups", map[string]any{"name": "AI", "interface": ""})
	if status != http.StatusBadRequest || out["field"] != "interface" {
		t.Errorf("ошибка firc: %d %v", status, out)
	}

	log, _ := e.srv.audit.Tail(5)
	if len(log) == 0 || !strings.Contains(strings.Join(log, "\n"), "firc.group.create") {
		t.Errorf("создание группы не попало в журнал: %v", log)
	}
}
