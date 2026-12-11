package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"netmgr/internal/conntrack"
)

func TestFircMonitorGroupsFlows(t *testing.T) {
	e := newTestEnv(t)
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/api/v1/groups" {
			_, _ = w.Write([]byte(`{"groups":[
				{"id":"aaaa1111","name":"GitHub","interface":"kpp","active":"kpp","live":true,"mark":1073807360},
				{"id":"bbbb2222","name":"Example","interface":"test1","active":"test1","live":false,"mark":1073938432}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	e.srv.monitorSnapshot = func() ([]conntrack.Flow, error) {
		return []conntrack.Flow{
			{Src: "10.1.0.3", Dst: "198.18.1.1", Mark: 0x40010000, BytesOut: 100, BytesIn: 200},
			{Src: "10.1.0.3", Dst: "198.18.1.2", Mark: 0x40010000, BytesOut: 10, BytesIn: 20},
			{Src: "10.1.0.4", Dst: "198.18.2.1", Mark: 0x40030000, BytesOut: 1, BytesIn: 2},
			{Src: "10.1.0.5", Dst: "1.1.1.1", Mark: 0}, // чужой поток, не учитывается
		}, nil
	}

	status, out := e.do("GET", "/api/firc/monitor", nil)
	if status != http.StatusOK || out["ok"] != true {
		t.Fatalf("мониторинг: %d %v", status, out)
	}
	if out["total"] != float64(3) || out["bytesIn"] != float64(222) || out["bytesOut"] != float64(111) {
		t.Errorf("итоги: %v", out)
	}
	groups, _ := out["groups"].([]any)
	if len(groups) != 2 {
		t.Fatalf("групп: %d", len(groups))
	}
	first := groups[0].(map[string]any)
	if first["name"] != "GitHub" || first["conns"] != float64(2) ||
		first["bytesIn"] != float64(220) || first["bytesOut"] != float64(110) {
		t.Errorf("группа GitHub: %v", first)
	}
	sources, _ := first["sources"].([]any)
	if len(sources) != 1 || sources[0].(map[string]any)["ip"] != "10.1.0.3" {
		t.Errorf("источники группы: %v", sources)
	}
	second := groups[1].(map[string]any)
	if second["name"] != "Example" || second["conns"] != float64(1) {
		t.Errorf("группа Example: %v", second)
	}
}

func TestFircMonitorWithoutFlows(t *testing.T) {
	e := newTestEnv(t)
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"groups":[]}`))
	})
	e.srv.monitorSnapshot = func() ([]conntrack.Flow, error) {
		return nil, errors.New("conntrack закрыт")
	}
	status, out := e.do("GET", "/api/firc/monitor", nil)
	if status != http.StatusOK || out["ok"] != false || !strings.Contains(out["error"].(string), "закрыт") {
		t.Errorf("мониторинг без потоков: %d %v", status, out)
	}
}

func TestFircCheckShowsRoute(t *testing.T) {
	e := newTestEnv(t)
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/groups":
			_, _ = w.Write([]byte(`{"groups":[{"id":"aaaa1111","name":"GitHub","interface":"kpp","active":"kpp","mark":1073807360}]}`))
		case r.URL.Path == "/api/v1/system/events":
			_, _ = w.Write([]byte(`{"events":[
				{"seq":1,"kind":"log","message":"x"},
				{"seq":2,"kind":"dns","name":"youtube.com","decision":"issued","fake":"198.18.1.1",
				 "group":{"id":"aaaa1111","name":"GitHub"},"reals":["140.82.121.4"]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	e.srv.fircResolve = func(name string) (int, error) {
		if name != "youtube.com" {
			t.Errorf("запрошен домен %q", name)
		}
		return 0, nil
	}

	status, out := e.do("POST", "/api/firc/check", map[string]any{"name": " YouTube.COM. "})
	if status != http.StatusOK {
		t.Fatalf("проверка: %d %v", status, out)
	}
	if out["decision"] != "issued" || out["interface"] != "kpp" || out["fake"] != "198.18.1.1" {
		t.Errorf("маршрут: %v", out)
	}

	// Без домена — понятная ошибка.
	status, _ = e.do("POST", "/api/firc/check", map[string]any{"name": "   "})
	if status != http.StatusBadRequest {
		t.Errorf("пустой домен: %d", status)
	}
}

func TestFircDNSStatsProxy(t *testing.T) {
	e := newTestEnv(t)
	fakeFircDaemon(t, e, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/system/dnsstats" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.RawQuery != "limit=25" {
			t.Errorf("параметры: %q", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"enabled":true,"queries":1500,"rows":[{"name":"youtube.com","queries":10}]}`))
	})
	status, out := e.do("GET", "/api/firc/dnsstats?limit=25", nil)
	if status != http.StatusOK || out["queries"] != float64(1500) {
		t.Errorf("счётчики: %d %v", status, out)
	}
	status, _ = e.do("GET", "/api/firc/dnsstats?limit=900", nil)
	if status != http.StatusBadRequest {
		t.Errorf("слишком большой limit: %d", status)
	}
}
