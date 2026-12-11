package firc

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFirc поднимает HTTP-сервер на unix-сокете с заданным обработчиком.
func fakeFirc(t *testing.T, h http.Handler) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "firc.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return New(sock)
}

func TestGroupsWithRulesAndSaveFlag(t *testing.T) {
	var gotPath, gotQuery string
	c := fakeFirc(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte(`{"groups":[{"id":"d663876a","name":"Example","interface":"test1","rules":[]}]}`))
	}))
	groups, err := c.Groups()
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/groups" || !strings.Contains(gotQuery, "with_rules=true") {
		t.Errorf("запрос: %s?%s", gotPath, gotQuery)
	}
	if len(groups) != 1 || groups[0]["name"] != "Example" {
		t.Errorf("группы: %v", groups)
	}
}

func TestCreateGroupSendsSaveAndBody(t *testing.T) {
	var body map[string]any
	var query string
	c := fakeFirc(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"id":"0a1b2c3d","name":"AI"}`))
	}))
	out, err := c.CreateGroup(map[string]any{"name": "AI", "interface": "nwg0", "enable": true})
	if err != nil {
		t.Fatal(err)
	}
	if query != "save=true" {
		t.Errorf("параметр save: %q", query)
	}
	if body["name"] != "AI" || body["interface"] != "nwg0" {
		t.Errorf("тело запроса: %v", body)
	}
	if out["id"] != "0a1b2c3d" {
		t.Errorf("ответ: %v", out)
	}
}

func TestErrorsCarryFircText(t *testing.T) {
	c := fakeFirc(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"group \"AI\": interface name is invalid","field":"interface","group":"0a1b2c3d"}`))
	}))
	_, err := c.CreateGroup(map[string]any{"name": "AI"})
	fe, ok := err.(*Error)
	if !ok {
		t.Fatalf("ожидалась *Error, получено %T: %v", err, err)
	}
	if fe.Status != 400 || fe.Field != "interface" || !strings.Contains(fe.Text, "interface name") {
		t.Errorf("ошибка: %+v", fe)
	}
}

func TestRuleAndGroupPaths(t *testing.T) {
	var paths []string
	c := fakeFirc(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
	}))
	_, _ = c.Group("g1")
	_, _ = c.CreateRule("g1", map[string]any{"type": "domain"})
	_, _ = c.UpdateRule("g1", "r1", map[string]any{"type": "domain"})
	_ = c.DeleteRule("g1", "r1")
	_, _ = c.UpdateGroup("g1", map[string]any{"name": "x"})
	_ = c.DeleteGroup("g1")
	want := []string{
		"GET /api/v1/groups/g1",
		"POST /api/v1/groups/g1/rules",
		"PUT /api/v1/groups/g1/rules/r1",
		"DELETE /api/v1/groups/g1/rules/r1",
		"PUT /api/v1/groups/g1",
		"DELETE /api/v1/groups/g1",
	}
	if strings.Join(paths, "|") != strings.Join(want, "|") {
		t.Errorf("пути:\n%v\nожидались:\n%v", paths, want)
	}
}

func TestAvailableWithoutSocket(t *testing.T) {
	c := New(filepath.Join(t.TempDir(), "none.sock"))
	if c.Available() {
		t.Error("без сокета сервис не доступен")
	}
	if _, err := c.Groups(); err == nil {
		t.Error("ожидалась ошибка без сокета")
	}
}

func TestInterfacesUsesSystemPath(t *testing.T) {
	var path string
	c := fakeFirc(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`{"interfaces":[{"id":"test1","role":"tunnel"}]}`))
	}))
	ifaces, err := c.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if path != "/api/v1/system/interfaces" {
		t.Errorf("путь: %s", path)
	}
	if len(ifaces) != 1 || ifaces[0]["id"] != "test1" {
		t.Errorf("интерфейсы: %v", ifaces)
	}
}
