package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"netmgr/internal/audit"
	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/firc"
	"netmgr/internal/firewall"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// testEnv — изолированная служба для HTTP-тестов: временные каталоги
// VPN и состояния, фиктивный nft (правила живой системы не трогаются),
// вход в панель и CSRF-токен.
type testEnv struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	client *http.Client
	csrf   string
	dir    string
}

const testPassword = "тестовый-пароль-123"

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()

	oldWG, oldAWG := vpn.DirWireGuard, vpn.DirAWG
	vpn.DirWireGuard = filepath.Join(dir, "wireguard")
	vpn.DirAWG = filepath.Join(dir, "amneziawg")
	oldAP := warp.AutopilotPath
	oldProton := warp.ProtonPath
	warp.AutopilotPath = filepath.Join(dir, "warp_autopilot.json")
	warp.ProtonPath = filepath.Join(dir, "proton.json")
	t.Cleanup(func() {
		vpn.DirWireGuard, vpn.DirAWG = oldWG, oldAWG
		warp.AutopilotPath = oldAP
		warp.ProtonPath = oldProton
	})

	fakeNft := filepath.Join(dir, "nft")
	if err := os.WriteFile(fakeNft, []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	ifaces := filepath.Join(dir, "interfaces")
	if err := os.WriteFile(ifaces, []byte("auto lo\niface lo inet loopback\n"), 0644); err != nil {
		t.Fatal(err)
	}

	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Username = "admin"
	cfg.PasswordHash = hash
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.RulesFile = filepath.Join(dir, "rules.nft")
	cfg.InterfacesFile = ifaces
	cfg.BackupDir = filepath.Join(dir, "backups")
	cfg.AuditFile = filepath.Join(dir, "audit.log")
	cfg.SysctlFile = filepath.Join(dir, "sysctl.conf")
	cfg.NFTBinary = fakeNft

	cfgPath := filepath.Join(dir, "config.json")
	srv := New(cfgPath, cfg, &firewall.State{}, audit.New(cfg.AuditFile))
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	// Демон firc тестам не нужен: сокет не существует, если тест не поднимает свой.
	srv.fircClient = firc.New(filepath.Join(dir, "firc.sock"))

	env := &testEnv{t: t, srv: srv, ts: ts, client: client, dir: dir}
	status, body := env.raw("POST", "/api/login", map[string]string{
		"username": "admin", "password": testPassword,
	}, false)
	if status != http.StatusOK {
		t.Fatalf("вход: %d %s", status, body)
	}
	_, body = env.raw("GET", "/api/session", nil, false)
	var sess struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &sess); err != nil || sess.CSRF == "" {
		t.Fatalf("сессия без CSRF: %s", body)
	}
	env.csrf = sess.CSRF
	return env
}

// raw выполняет запрос; csrf=true добавляет заголовок CSRF.
func (e *testEnv) raw(method, path string, body any, csrf bool) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf && e.csrf != "" {
		req.Header.Set("X-CSRF-Token", e.csrf)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// do — запрос с CSRF (для изменяющих методов) и разбором JSON.
func (e *testEnv) do(method, path string, body any) (int, map[string]any) {
	e.t.Helper()
	status, raw := e.raw(method, path, body, method != "GET")
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return status, out
}

// serverByID возвращает представление сервера из списка API.
func (e *testEnv) serverByID(id string) map[string]any {
	e.t.Helper()
	_, out := e.do("GET", "/api/vpn-servers", nil)
	for _, s := range out["servers"].([]any) {
		m := s.(map[string]any)
		if m["id"] == id {
			return m
		}
	}
	e.t.Fatalf("сервер %q не найден", id)
	return nil
}

// clientSegByName — идентификатор клиента по имени.
func (e *testEnv) clientSegByName(serverID, name string) string {
	e.t.Helper()
	s := e.serverByID(serverID)
	for _, c := range s["clients"].([]any) {
		m := c.(map[string]any)
		if m["name"] == name {
			return m["seg"].(string)
		}
	}
	e.t.Fatalf("клиент %q не найден", name)
	return ""
}
