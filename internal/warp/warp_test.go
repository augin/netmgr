package warp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mockCF поднимает поддельный API Cloudflare и подменяет базовые URL.
func mockCF(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /reg", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "test-id-123", "token": "test-token", "warp_enabled": false,
			"account": map[string]any{"account_type": "free", "warp_plus": false},
			"config": map[string]any{
				"client_id": "AAAA",
				"peers":     []map[string]string{{"public_key": WarpPeerPublicKey}},
				"interface": map[string]any{"addresses": map[string]string{
					"v4": "172.16.0.2", "v6": "2606:4700:110:8000::1",
				}},
			},
		})
	})
	mux.HandleFunc("PUT /reg/test-id-123/account", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["license"] == "bad" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"code":1046,"message":"Invalid license"}]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"account_type": "paid", "quota": 1000, "premium_data": 1000,
		})
	})
	mux.HandleFunc("PATCH /reg/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "test-id-123", "token": "test-token", "warp_enabled": true,
			"config": map[string]any{
				"peers": []map[string]string{{"public_key": WarpPeerPublicKey}},
				"interface": map[string]any{"addresses": map[string]string{
					"v4": "172.16.0.2", "v6": "2606:4700:110:8000::1",
				}},
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	oldP, oldF := apiBasePrimary, apiBaseFallback
	apiBasePrimary, apiBaseFallback = srv.URL, ""
	t.Cleanup(func() { apiBasePrimary, apiBaseFallback = oldP, oldF })
	return srv
}

func TestRegister(t *testing.T) {
	mockCF(t)
	a, err := Register(context.Background(), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "test-id-123" || a.Token == "" {
		t.Errorf("идентификаторы: %+v", a)
	}
	if a.AddressV4 != "172.16.0.2/32" {
		t.Errorf("адрес v4: %q", a.AddressV4)
	}
	if a.AddressV6 != "2606:4700:110:8000::1/128" {
		t.Errorf("адрес v6: %q", a.AddressV6)
	}
	if a.PeerPublicKey != WarpPeerPublicKey {
		t.Errorf("ключ пира: %q", a.PeerPublicKey)
	}
	if a.WarpPlus {
		t.Errorf("бесплатная учётка помечена как WARP+")
	}
	// Приватный ключ соответствует публичному.
	pub, err := PublicKeyOf(a.PrivateKey)
	if err != nil || pub != a.PublicKey {
		t.Errorf("ключи не совпадают: %v", err)
	}
}

func TestConf(t *testing.T) {
	a := &Account{
		PrivateKey: "PRIV", PublicKey: "PUB", PeerPublicKey: "PEER",
		AddressV4: "172.16.0.2/32", Endpoint: "",
	}
	conf := a.Conf()
	for _, want := range []string{
		"PrivateKey = PRIV", "Address = 172.16.0.2/32", "DNS = 1.1.1.1",
		"PublicKey = PEER", "AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = engage.cloudflareclient.com:2408", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("нет %q в конфиге:\n%s", want, conf)
		}
	}
}

func TestImport(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	text := "[Interface]\nPrivateKey = " + priv + "\nAddress = 172.16.0.5/32\n\n" +
		"[Peer]\nPublicKey = " + WarpPeerPublicKey + "\nAllowedIPs = 0.0.0.0/0\n" +
		"Endpoint = 162.159.192.5:2408\n"
	a, err := Import(text)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Imported || a.PrivateKey != priv || a.AddressV4 != "172.16.0.5/32" {
		t.Errorf("импорт: %+v", a)
	}
	if a.PeerPublicKey != WarpPeerPublicKey || a.Endpoint != "162.159.192.5:2408" {
		t.Errorf("пир/endpoint: %+v", a)
	}
	// Без пира — отказ.
	if _, err := Import("[Interface]\nPrivateKey = X\nAddress = 10.0.0.2/32\n"); err == nil {
		t.Errorf("импорт без пира должен отказывать")
	}
}

func TestSaveLoadDelete(t *testing.T) {
	old := FilePath
	FilePath = filepath.Join(t.TempDir(), "warp.json")
	t.Cleanup(func() { FilePath = old })

	// Пустого файла ещё нет.
	a, err := Load()
	if err != nil || a != nil {
		t.Fatalf("до сохранения: a=%v err=%v", a, err)
	}
	// Сохранение и чтение.
	want := &Account{ID: "id1", Token: "tok", PrivateKey: "priv",
		PublicKey: "pub", AddressV4: "172.16.0.2/32", CreatedAt: time.Now().UTC()}
	if err := Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != "id1" || got.PrivateKey != "priv" {
		t.Fatalf("после сохранения: %+v", got)
	}
	// Удаление.
	if err := Delete(); err != nil {
		t.Fatal(err)
	}
	if err := Delete(); err != nil {
		t.Errorf("повторное удаление: %v", err)
	}
	if a, _ := Load(); a != nil {
		t.Errorf("после удаления запись осталась")
	}
}

func TestAccountOps(t *testing.T) {
	mockCF(t)
	a, err := Register(context.Background(), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" {
		t.Fatal("нет Device ID")
	}

	// Лицензия WARP+ привязывается, тариф обновляется.
	if err := ApplyLicense(context.Background(), http.DefaultClient, a, "GOOD-KEY"); err != nil {
		t.Fatalf("лицензия: %v", err)
	}
	if !a.WarpPlus {
		t.Errorf("тариф не обновился: %+v", a)
	}
	// Неверный ключ — понятная ошибка.
	if err := ApplyLicense(context.Background(), http.DefaultClient, a, "bad"); err == nil ||
		!strings.Contains(err.Error(), "неверный ключ") {
		t.Errorf("ошибка неверного ключа: %v", err)
	}
	// Пустой ключ — отказ без запроса.
	if err := ApplyLicense(context.Background(), nil, a, "  "); err == nil {
		t.Errorf("пустой ключ принят")
	}

	// Перевыпуск меняет ключи, сохраняет регистрацию.
	oldPriv, oldPub := a.PrivateKey, a.PublicKey
	if err := RotateKey(context.Background(), http.DefaultClient, a); err != nil {
		t.Fatalf("перевыпуск: %v", err)
	}
	if a.PrivateKey == oldPriv || a.PublicKey == oldPub {
		t.Error("ключи не изменились")
	}
	if a.ID != "test-id-123" || a.Token == "" {
		t.Errorf("регистрация потеряна: %+v", a.ID)
	}
	pub, err := PublicKeyOf(a.PrivateKey)
	if err != nil || pub != a.PublicKey {
		t.Errorf("ключи не соответствуют: %v", err)
	}
}

func TestNormalizeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"172.16.0.2":    "172.16.0.2/32",
		" 10.1.0.5/32 ": "10.1.0.5/32",
		"172.16.0.2/24": "172.16.0.2/32",
		"2001:db8::1":   "",
		"не-адрес":      "",
		"":              "",
	} {
		got, err := NormalizeAddress(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q: ожидался отказ", in)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: got %q, err %v", in, got, err)
		}
	}
}

func TestRegisterViaProxyValidation(t *testing.T) {
	if _, err := RegisterViaProxy(context.Background(), "ftp://proxy:3128"); err == nil {
		t.Error("нечастный схематип прокси принят")
	}
	if _, err := RegisterViaProxy(context.Background(), "http://"); err == nil {
		t.Error("прокси без хоста принят")
	}
}
