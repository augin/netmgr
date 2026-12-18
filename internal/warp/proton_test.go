package warp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netmgr/internal/vpn"
)

func TestProtonParseAndServers(t *testing.T) {
	priv, _, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, srvPub, err := vpn.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	conf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n\n[Peer]\n# NL-FREE#149\nPublicKey = " + srvPub + "\nEndpoint = 185.159.157.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	p, srv, err := parseProtonConf(conf)
	if err != nil {
		t.Fatal(err)
	}
	if p != priv || srv.PublicKey != srvPub || srv.Endpoint != "185.159.157.1:51820" ||
		srv.Name != "NL-FREE#149" || srv.Country != "NL" {
		t.Errorf("разбор конфига Proton: priv=%q srv=%+v", p, srv)
	}
	if pk, err := PublicKeyOf(p); err != nil || pk == "" {
		t.Errorf("не выведен публичный ключ: %v", err)
	}
	if _, _, err := parseProtonConf(strings.Replace(conf, srvPub, "не ключ", 1)); err == nil {
		t.Error("некорректный PublicKey принят")
	}
	logicals := []protonLogical{
		{Name: "NL-FREE#149", ExitCountry: "NL", Tier: 0, Status: 1, Load: 30, Servers: []struct {
			EntryIP         string
			X25519PublicKey string
			Status          int
		}{{EntryIP: "185.159.157.1", X25519PublicKey: srvPub, Status: 1}}},
		{Name: "Paid", ExitCountry: "DE", Tier: 2, Status: 1},
	}
	list := freeServers(logicals)
	if len(list) != 1 || list[0].Endpoint != "185.159.157.1:51820" || list[0].Country != "NL" {
		t.Errorf("freeServers: %+v", list)
	}
}

func TestProtonFreeFlowWithMockAPI(t *testing.T) {
	var certCalls, serversCalls, sessionCalls int
	_, srvPub, _ := vpn.GenerateKeypair()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/proton/session":
			sessionCalls++
			_, _ = w.Write([]byte(`{"ok":true,"session":{"uid":"uid1","accessToken":"at1","refreshToken":"rt1"}}`))
		case "/vpn/v1/certificate":
			certCalls++
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if !strings.Contains(body["ClientPublicKey"], "BEGIN PUBLIC KEY") {
				t.Errorf("сертификат без PEM: %v", body)
			}
			if r.Header.Get("x-pm-uid") != "uid1" || r.Header.Get("Authorization") != "Bearer at1" {
				t.Errorf("заголовки сессии: uid=%q auth=%q", r.Header.Get("x-pm-uid"), r.Header.Get("Authorization"))
			}
			exp := time.Now().Add(7 * 24 * time.Hour).Unix()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "ExpirationTime": exp, "RefreshTime": exp - 86400,
			})
		case "/vpn/v1/logicals":
			serversCalls++
			if r.Header.Get("Authorization") != "Bearer at1" {
				t.Errorf("логические серверы без токена")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"LogicalServers": []map[string]any{{
					"Name": "NL-FREE#1", "ExitCountry": "nl", "City": "Amsterdam", "Tier": 0, "Status": 1, "Load": 20,
					"Servers": []map[string]any{{"EntryIP": "192.0.2.10", "X25519PublicKey": srvPub, "Status": 1}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	oldPath, oldAPI, oldSession := ProtonPath, protonAPIBase, protonSessionURL
	ProtonPath = filepath.Join(t.TempDir(), "proton.json")
	protonAPIBase, protonSessionURL = ts.URL, ts.URL+"/api/proton/session"
	defer func() { ProtonPath, protonAPIBase, protonSessionURL = oldPath, oldAPI, oldSession }()

	if _, err := ProtonConnect(context.Background(), ProtonConnectRequest{}); err == nil {
		t.Fatal("подключение без согласия принято")
	}
	a, err := ProtonConnect(context.Background(), ProtonConnectRequest{AcceptThirdParty: true})
	if err != nil {
		t.Fatalf("ProtonConnect: %v", err)
	}
	if a.Source != ProtonSourceFree || a.PublicKey == "" || a.CertExpires.IsZero() || len(a.Servers) != 1 {
		t.Fatalf("аккаунт после подключения: %+v", a)
	}
	if a.Servers[0].Endpoint != "192.0.2.10:51820" || a.Servers[0].Country != "NL" {
		t.Errorf("сервер: %+v", a.Servers[0])
	}
	pub1, seed1 := a.PublicKey, a.Secrets.Seed
	// Повторное подключение сохраняет ключ.
	a2, err := ProtonConnect(context.Background(), ProtonConnectRequest{AcceptThirdParty: true})
	if err != nil {
		t.Fatalf("повторный ProtonConnect: %v", err)
	}
	if a2.PublicKey != pub1 || a2.Secrets.Seed != seed1 {
		t.Error("повторное подключение сменило ключ")
	}
	// Обновление перевыпускает сертификат и серверы.
	before := certCalls
	if _, err := ProtonRefresh(context.Background(), ""); err != nil {
		t.Fatalf("ProtonRefresh: %v", err)
	}
	if certCalls != before+1 || serversCalls == 0 {
		t.Errorf("обновление: cert %d→%d, servers %d", before, certCalls, serversCalls)
	}
	// Продление по сроку из ProtonMaintain.
	raw, _ := os.ReadFile(ProtonPath)
	var disk ProtonAccount
	_ = json.Unmarshal(raw, &disk)
	disk.CertRefresh = time.Now().Add(-time.Hour)
	raw, _ = json.Marshal(&disk)
	_ = os.WriteFile(ProtonPath, raw, 0600)
	before = certCalls
	if err := ProtonMaintain(context.Background(), ""); err != nil {
		t.Fatalf("ProtonMaintain: %v", err)
	}
	if certCalls != before+1 {
		t.Errorf("ProtonMaintain не продлил сертификат: %d→%d", before, certCalls)
	}
	if fi, err := os.Stat(ProtonPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("права файла ProtonPath: %v %v", fi, err)
	}
}
