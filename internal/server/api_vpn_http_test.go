package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netmgr/internal/vpn"
)

// createWGServer создаёт сервер WireGuard на TEST-NET-адресе.
func createWGServer(t *testing.T, e *testEnv, id string) {
	t.Helper()
	status, out := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "wireguard", "id": id, "name": "Тест " + id,
		"address": "192.0.2.1/24", "listen_port": 51820,
	})
	if status != http.StatusOK {
		t.Fatalf("создание сервера: %d %v", status, out)
	}
}

// updateServer — полный запрос настроек (как из интерфейса).
func updateServer(e *testEnv, id string, over map[string]any) (int, map[string]any) {
	body := map[string]any{
		"name": "Тест " + id, "address": "192.0.2.1/24", "listen_port": 51820,
		"mtu": 0, "endpoint_host": "vpn.example.com", "nat_mode": "none",
		"lan_access": []string{},
	}
	for k, v := range over {
		body[k] = v
	}
	return e.do("PUT", "/api/vpn-servers/wireguard/"+id, body)
}

func TestVPNServerCreateValidation(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	if status, _ := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "wireguard", "id": "srv1", "address": "192.0.2.1/24",
	}); status != http.StatusConflict {
		t.Errorf("дубль имени: %d, ожидался 409", status)
	}
	if status, _ := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "openvpn", "id": "x", "address": "192.0.2.1/24",
	}); status != http.StatusBadRequest {
		t.Errorf("неизвестный тип: %d, ожидался 400", status)
	}
	if _, err := os.Stat(filepath.Join(vpn.DirWireGuard, "srv1.conf")); err != nil {
		t.Errorf("конфиг сервера не записан: %v", err)
	}
	if srv := e.serverByID("srv1"); srv["listen_port"].(float64) != 51820 {
		t.Errorf("порт сервера: %v", srv["listen_port"])
	}
}

func TestVPNServerUpdateValidation(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	cases := map[string]map[string]any{
		"неизвестный режим NAT":    {"nat_mode": "bogus"},
		"некорректная подсеть LAN": {"lan_access": []string{"10.1.0.5/33"}},
		"пробел в Endpoint":        {"endpoint_host": "a b"},
		"обфускация на WireGuard":  {"amnezia": map[string]any{"jc": 4}},
	}
	for name, over := range cases {
		if status, out := updateServer(e, "srv1", over); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v, ожидался 400", name, status, out)
		}
	}
}

// Регрессия 1.0.36: пустой список LAN должен очищать доступ.
func TestVPNLANAccessCanBeCleared(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	if status, out := updateServer(e, "srv1", map[string]any{
		"lan_access": []string{"10.1.0.0/24"},
	}); status != http.StatusOK {
		t.Fatalf("добавление сегмента: %d %v", status, out)
	}
	if got := len(e.srv.currentState().VPNLAN); got != 1 {
		t.Fatalf("правил LAN после добавления: %d, ожидалось 1", got)
	}

	if status, out := updateServer(e, "srv1", map[string]any{
		"lan_access": []string{},
	}); status != http.StatusOK {
		t.Fatalf("удаление сегмента: %d %v", status, out)
	}
	if lan := e.serverByID("srv1")["lan_access"].([]any); len(lan) != 0 {
		t.Errorf("lan_access после очистки: %v", lan)
	}
	if got := len(e.srv.currentState().VPNLAN); got != 0 {
		t.Errorf("правил LAN в состоянии после очистки: %d", got)
	}
}

// Режимы NAT переключают подсети в правилах файрвола.
func TestVPNNATModesSyncFirewall(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")

	updateServer(e, "srv1", map[string]any{"nat_mode": "full"})
	if got := e.srv.currentState().VPNNAT; len(got) != 1 || got[0] != "192.0.2.0/24" {
		t.Errorf("полный NAT: %v", got)
	}

	updateServer(e, "srv1", map[string]any{"nat_mode": "internet"})
	st := e.srv.currentState()
	if len(st.VPNNAT) != 0 || len(st.VPNNATInternet) != 1 {
		t.Errorf("NAT «Интернет»: full=%v internet=%v", st.VPNNAT, st.VPNNATInternet)
	}

	updateServer(e, "srv1", map[string]any{"nat_mode": "none"})
	st = e.srv.currentState()
	if len(st.VPNNAT) != 0 || len(st.VPNNATInternet) != 0 {
		t.Errorf("без NAT остались подсети: %v %v", st.VPNNAT, st.VPNNATInternet)
	}
}

func TestVPNClientLifecycle(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")
	updateServer(e, "srv1", map[string]any{"endpoint_host": "vpn.example.com"})

	// Адреса назначаются по порядку, первый свободный — .2.
	for _, name := range []string{"phone", "tablet"} {
		if status, out := e.do("POST", "/api/vpn-servers/wireguard/srv1/clients",
			map[string]any{"name": name}); status != http.StatusOK {
			t.Fatalf("клиент %s: %d %v", name, status, out)
		}
	}
	srv := e.serverByID("srv1")
	ips := []string{}
	for _, c := range srv["clients"].([]any) {
		ips = append(ips, c.(map[string]any)["ip"].(string))
	}
	if strings.Join(ips, ",") != "192.0.2.2,192.0.2.3" {
		t.Errorf("адреса клиентов: %v", ips)
	}

	// Адрес вне подсети, занятый адрес.
	if status, _ := e.do("POST", "/api/vpn-servers/wireguard/srv1/clients",
		map[string]any{"name": "x", "ip": "10.9.9.9"}); status != http.StatusBadRequest {
		t.Errorf("адрес вне подсети: %d, ожидался 400", status)
	}
	if status, _ := e.do("POST", "/api/vpn-servers/wireguard/srv1/clients",
		map[string]any{"name": "x", "ip": "192.0.2.2"}); status != http.StatusConflict {
		t.Errorf("занятый адрес: %d, ожидался 409", status)
	}

	// Выключение: пир уходит из конфига и в парковку.
	seg := e.clientSegByName("srv1", "phone")
	if status, out := e.do("PUT", "/api/vpn-servers/wireguard/srv1/clients/"+seg,
		map[string]any{"name": "phone", "ip": "", "disabled": true}); status != http.StatusOK {
		t.Fatalf("выключение: %d %v", status, out)
	}
	conf, err := os.ReadFile(filepath.Join(vpn.DirWireGuard, "srv1.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(conf), "[Peer]"); n != 1 {
		t.Errorf("пиров в конфиге после выключения: %d, ожидался 1", n)
	}

	// Включение возвращает пира.
	if status, _ := e.do("PUT", "/api/vpn-servers/wireguard/srv1/clients/"+seg,
		map[string]any{"name": "phone", "ip": "", "disabled": false}); status != http.StatusOK {
		t.Fatalf("включение: %d", status)
	}
	conf, _ = os.ReadFile(filepath.Join(vpn.DirWireGuard, "srv1.conf"))
	if n := strings.Count(string(conf), "[Peer]"); n != 2 {
		t.Errorf("пиров после включения: %d, ожидалось 2", n)
	}

	// .conf содержит ключ клиента и Endpoint по умолчанию из настроек.
	status, raw := e.raw("GET", "/api/vpn-servers/wireguard/srv1/clients/"+seg+"/conf", nil, false)
	if status != http.StatusOK {
		t.Fatalf(".conf: %d %s", status, raw)
	}
	for _, want := range []string{"PrivateKey = ", "Endpoint = vpn.example.com:51820", "Address = 192.0.2.2/24"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf(".conf без %q:\n%s", want, raw)
		}
	}

	// QR — SVG.
	status, raw = e.raw("GET", "/api/vpn-servers/wireguard/srv1/clients/"+seg+"/qr", nil, false)
	if status != http.StatusOK || !strings.HasPrefix(string(raw), "<svg") {
		t.Errorf("QR: %d %.40s", status, raw)
	}

	// Удаление клиента; повторный запрос конфига — 404.
	if status, _ := e.do("DELETE", "/api/vpn-servers/wireguard/srv1/clients/"+seg, nil); status != http.StatusOK {
		t.Fatalf("удаление клиента: %d", status)
	}
	if status, _ := e.raw("GET", "/api/vpn-servers/wireguard/srv1/clients/"+seg+"/conf", nil, false); status != http.StatusNotFound {
		t.Errorf(".conf удалённого клиента: %d, ожидался 404", status)
	}
}

func TestVPNClientConfWithoutPrivateKey(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")
	updateServer(e, "srv1", map[string]any{})

	// Клиент, добавленный не через панель: ключа в метаданных нет.
	t0, err := vpn.Read(vpn.KindWireGuard, "srv1")
	if err != nil {
		t.Fatal(err)
	}
	_, pub, _ := vpn.GenerateKeypair()
	t0.Peers = append(t0.Peers, vpn.Peer{PublicKey: pub, AllowedIPs: "192.0.2.9/32"})
	if err := t0.Save(vpn.KindWireGuard); err != nil {
		t.Fatal(err)
	}
	seg := clientSegOf(pub)
	status, raw := e.raw("GET", "/api/vpn-servers/wireguard/srv1/clients/"+seg+"/conf", nil, false)
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "приватный ключ") {
		t.Errorf("клиент без ключа: %d %s", status, raw)
	}
}

// Удаление сервера убирает конфиг, метаданные и NAT-подсети.
func TestVPNServerDeleteCleansUp(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")
	updateServer(e, "srv1", map[string]any{"nat_mode": "full"})

	if status, out := e.do("DELETE", "/api/vpn/wireguard/srv1", nil); status != http.StatusOK {
		t.Fatalf("удаление: %d %v", status, out)
	}
	if _, err := os.Stat(filepath.Join(vpn.DirWireGuard, "srv1.conf")); !os.IsNotExist(err) {
		t.Error("конфиг не удалён")
	}
	if _, ok := e.srv.cfg.VPNServers["wireguard:srv1"]; ok {
		t.Error("метаданные сервера остались")
	}
	if got := e.srv.currentState().VPNNAT; len(got) != 0 {
		t.Errorf("NAT-подсети остались после удаления: %v", got)
	}
}

// Регрессия этапа 1: если метаданные не сохраняются, клиент получает
// ошибку, а не молчаливый успех.
func TestVPNServerDeleteReportsSaveFailure(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")
	updateServer(e, "srv1", map[string]any{"nat_mode": "full"})

	// Каталог конфигурации панели недоступен для записи:
	// путь вида «файл/config.json» не создать.
	blocker := filepath.Join(e.dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	e.srv.cfgPath = filepath.Join(blocker, "config.json")

	status, out := e.do("DELETE", "/api/vpn/wireguard/srv1", nil)
	if status != http.StatusInternalServerError {
		t.Fatalf("удаление при сбое сохранения: %d %v, ожидался 500", status, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "метаданные") {
		t.Errorf("текст ошибки: %q", msg)
	}
}

// clientSegOf — идентификатор клиента по публичному ключу (как в API).
func clientSegOf(pub string) string {
	return clientSeg(pub)
}

func TestVPNServerClientEndpoint(t *testing.T) {
	e := newTestEnv(t)
	createWGServer(t, e, "srv1")
	if status, _ := e.do("POST", "/api/vpn-servers/wireguard/srv1/clients",
		map[string]any{"name": "phone"}); status != http.StatusOK {
		t.Fatalf("клиент: %d", status)
	}
	// Endpoint клиента — адрес, с которого он подключился (из состояния
	// туннеля); пока туннель не работает, его нет.
	srv := e.serverByID("srv1")
	clients, _ := srv["clients"].([]any)
	if len(clients) == 0 {
		t.Fatal("клиенты не показаны")
	}
	c := clients[0].(map[string]any)
	if _, ok := c["endpoint"]; !ok {
		t.Errorf("нет поля endpoint: %v", c)
	}
	if c["endpoint"] != "" {
		t.Errorf("endpoint при остановленном туннеле: %v", c["endpoint"])
	}
}

// TestVPNServerCreateAWGObfs — AWG-сервер без параметров обфускации
// получает сгенерированные, и они попадают в конфиги клиентов.
func TestVPNServerCreateAWGObfs(t *testing.T) {
	e := newTestEnv(t)
	status, out := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "awg", "id": "awg1", "name": "Тест AWG",
		"address": "192.0.2.1/24", "listen_port": 51821,
	})
	if status != http.StatusOK {
		t.Fatalf("создание: %d %v", status, out)
	}
	srv := out["server"].(map[string]any)
	a, _ := srv["amnezia"].(map[string]any)
	if a == nil {
		t.Fatal("после создания нет параметров обфускации")
	}
	if jc := a["jc"].(float64); jc < 3 || jc > 8 {
		t.Errorf("Jc: %v", jc)
	}
	// Конфиг сервера содержит параметры.
	tun, err := vpn.Read(vpn.KindAWG, "awg1")
	if err != nil || tun.Amnezia == nil {
		t.Fatalf("конфиг сервера: %v", err)
	}
	// Клиент получает конфиг с обфускацией.
	status, _ = e.do("POST", "/api/vpn-servers/awg/awg1/clients",
		map[string]any{"name": "phone"})
	if status != http.StatusOK {
		t.Fatalf("клиент: %d", status)
	}
	srv = e.serverByID("awg1")
	clients, _ := srv["clients"].([]any)
	seg := clients[0].(map[string]any)["seg"].(string)
	_, body := e.raw("GET", "/api/vpn-servers/awg/awg1/clients/"+seg+"/conf", nil, false)
	conf := string(body)
	for _, want := range []string{"Jc = ", "Jmin = ", "Jmax = ", "S1 = ", "S2 = ", "H1 = ", "H4 = ",
		"DNS = 192.0.2.1", "MTU = 1376", "I1 = "} {
		if !strings.Contains(conf, want) {
			t.Errorf("нет %q в конфиге клиента:\n%s", want, conf)
		}
	}
	// Сигнатура I1–I5 принадлежит клиенту и стабильна между скачиваниями.
	i1 := ""
	for _, ln := range strings.Split(conf, "\n") {
		if strings.HasPrefix(ln, "I1 = ") {
			i1 = ln
			break
		}
	}
	_, body2 := e.raw("GET", "/api/vpn-servers/awg/awg1/clients/"+seg+"/conf", nil, false)
	if !strings.Contains(string(body2), i1) {
		t.Errorf("сигнатура клиента изменилась между скачиваниями")
	}
}

// TestVPNServerCreateObfsRules — обфускация только для AWG и с проверкой.
func TestVPNServerCreateObfsRules(t *testing.T) {
	e := newTestEnv(t)
	amnezia := map[string]any{"jc": 4, "jmin": 64, "jmax": 128,
		"s1": 20, "s2": 25, "h1": 100000001, "h2": 1200000001,
		"h3": 2400000001, "h4": 3600000001}
	// WireGuard с обфускацией — отказ.
	status, _ := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "wireguard", "id": "wg1", "address": "192.0.2.1/24",
		"listen_port": 51820, "amnezia": amnezia,
	})
	if status != http.StatusBadRequest {
		t.Errorf("WG с обфускацией: %d, ожидался отказ", status)
	}
	// AWG с явными параметрами — сохраняются как есть.
	status, out := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "awg", "id": "awg2", "address": "192.0.2.1/24",
		"listen_port": 51821, "amnezia": amnezia,
	})
	if status != http.StatusOK {
		t.Fatalf("AWG: %d %v", status, out)
	}
	tun, err := vpn.Read(vpn.KindAWG, "awg2")
	if err != nil {
		t.Fatal(err)
	}
	if tun.Amnezia == nil || tun.Amnezia.Jc != 4 || tun.Amnezia.H4 != 3600000001 {
		t.Errorf("сохранённые параметры: %+v", tun.Amnezia)
	}
	// Некорректные параметры — отказ.
	status, _ = e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "awg", "id": "awg3", "address": "192.0.2.1/24",
		"listen_port": 51822,
		"amnezia":     map[string]any{"jc": 4, "jmin": 100, "jmax": 50},
	})
	if status != http.StatusBadRequest {
		t.Errorf("Jmin>Jmax: %d, ожидался отказ", status)
	}
}

// TestVPNServerCreateAWGObfsVersions — создание AWG-сервера с выбранной
// версией обфускации: параметры версии попадают в конфиг сервера и
// клиентов; по умолчанию — последняя (3.1).
func TestVPNServerCreateAWGObfsVersions(t *testing.T) {
	e := newTestEnv(t)
	check := func(id, version string, want ...string) {
		t.Helper()
		body := map[string]any{
			"kind": "awg", "id": id, "address": "192.0.2.1/24",
			"listen_port": 51830, "obfs_version": version,
		}
		status, out := e.do("POST", "/api/vpn-servers", body)
		if status != http.StatusOK {
			t.Fatalf("%s: создание: %d %v", id, status, out)
		}
		status, _ = e.do("POST", "/api/vpn-servers/awg/"+id+"/clients",
			map[string]any{"name": "phone"})
		if status != http.StatusOK {
			t.Fatalf("%s: клиент: %d", id, status)
		}
		srv := e.serverByID(id)
		seg := srv["clients"].([]any)[0].(map[string]any)["seg"].(string)
		_, conf := e.raw("GET", "/api/vpn-servers/awg/"+id+"/clients/"+seg+"/conf", nil, false)
		text := string(conf)
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s (%s): нет %q в конфиге клиента:\n%s", id, version, w, text)
			}
		}
	}
	// 1.5: числовые H и сигнатура I1.
	check("awg15", "1.5", "I1 = ")
	// 2.0: H-диапазоны, без сигнатуры.
	status, _ := e.do("GET", "/api/vpn-servers", nil)
	_ = status
	tun20, err := vpn.Read(vpn.KindAWG, "awg15")
	if err != nil {
		t.Fatal(err)
	}
	if tun20.Amnezia == nil || tun20.Amnezia.I1 == "" || tun20.Amnezia.H1Range != "" {
		t.Errorf("awg15 параметры: %+v", tun20.Amnezia)
	}
	// 2.0
	check("awg20", "2.0")
	tun20, err = vpn.Read(vpn.KindAWG, "awg20")
	if err != nil {
		t.Fatal(err)
	}
	if tun20.Amnezia == nil || tun20.Amnezia.H1Range == "" || tun20.Amnezia.I1 != "" {
		t.Errorf("awg20 параметры: %+v", tun20.Amnezia)
	}
	if got := tun20.AWGVersion(); got != "AWG 2.0" {
		t.Errorf("awg20 версия: %s", got)
	}
	// 3.1 (по умолчанию — пустая версия): заголовки, флаги, S3/S4.
	check("awg31", "", "HeaderProtectionKey = ", "RandomTrailers = on",
		"DisableCookies = on", "ContentPaddingAddition = ", "S3 = ", "S4 = ")
	tun31, err := vpn.Read(vpn.KindAWG, "awg31")
	if err != nil {
		t.Fatal(err)
	}
	if got := tun31.AWGVersion(); got != "AWG 3.1" {
		t.Errorf("awg31 версия: %s", got)
	}
	// Неизвестная версия — отказ.
	if status, _ := e.do("POST", "/api/vpn-servers", map[string]any{
		"kind": "awg", "id": "awgxx", "address": "192.0.2.1/24",
		"listen_port": 51831, "obfs_version": "9.9",
	}); status != http.StatusBadRequest {
		t.Errorf("неизвестная версия: %d", status)
	}
}
