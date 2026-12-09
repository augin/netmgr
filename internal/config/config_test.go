package config

import (
	"os"
	"path/filepath"
	"testing"

	"netmgr/internal/auth"
)

func TestLoadGeneratesPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg, generated, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if generated == "" {
		t.Fatal("пароль не сгенерирован при создании конфигурации")
	}
	if !auth.VerifyPassword(generated, cfg.PasswordHash) {
		t.Error("сгенерированный пароль не проходит проверку")
	}
	if cfg.ListenHTTP != ":80" || cfg.ListenHTTPS != ":443" {
		t.Errorf("порты по умолчанию неверны: %q %q", cfg.ListenHTTP, cfg.ListenHTTPS)
	}
	if cfg.InterfacesFile != "/etc/network/interfaces" {
		t.Errorf("interfaces_file = %q", cfg.InterfacesFile)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("конфигурация не сохранена: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("права файла конфигурации %o, ожидалось 0600", st.Mode().Perm())
	}

	// Повторная загрузка не должна менять пароль.
	cfg2, generated2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if generated2 != "" {
		t.Error("пароль сгенерирован повторно при существующей конфигурации")
	}
	if cfg2.PasswordHash != cfg.PasswordHash {
		t.Error("хеш пароля изменился")
	}
}

func TestValidateInterfaceLabels(t *testing.T) {
	if err := ValidateInterfaceLabels(map[string]string{"ens224": "WAN", "br0": "Локальная сеть"}); err != nil {
		t.Errorf("корректные названия отклонены: %v", err)
	}
	if err := ValidateInterfaceLabels(nil); err != nil {
		t.Errorf("пустой набор отклонён: %v", err)
	}
	bad := []struct{ name, label string }{
		{"", "WAN"},
		{"ens224", ""},
		{"ens224", "очень-длинное-название-интерфейса-которое-превышает-лимит"},
		{"ens224", `WAN "хак"`},
		{"оченьдлинноеимяинтерфейса", "LAN"},
	}
	for _, tc := range bad {
		if err := ValidateInterfaceLabels(map[string]string{tc.name: tc.label}); err == nil {
			t.Errorf("название %q=%q должно быть отклонено", tc.name, tc.label)
		}
	}
}

func TestLoadWithoutHashGenerates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"username":"operator","listen_https":"127.0.0.1:8443"}`), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, generated, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if generated == "" {
		t.Fatal("пароль не сгенерирован для конфигурации без password_hash")
	}
	if cfg.Username != "operator" {
		t.Errorf("username = %q, ожидалось operator", cfg.Username)
	}
	if cfg.ListenHTTP != ":80" {
		t.Errorf("не применились значения по умолчанию: listen_http = %q", cfg.ListenHTTP)
	}
	if !auth.VerifyPassword(generated, cfg.PasswordHash) {
		t.Error("пароль не проходит проверку")
	}
}
