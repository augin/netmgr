package tlscert

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Ensure создаёт самоподписанный сертификат; повторный вызов не
// перевыпускает существующий.
func TestEnsureCreatesAndKeepsCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	if err := Ensure(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	info, err := ReadInfo(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.SelfSigned {
		t.Error("сертификат должен быть самоподписанным")
	}
	if info.DaysLeft < 300 {
		t.Errorf("срок действия: %d дн., ожидалось больше года", info.DaysLeft)
	}
	if info.NotAfter.Before(time.Now()) {
		t.Error("сертификат уже просрочен")
	}

	before, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := Ensure(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(certPath)
	if string(before) != string(after) {
		t.Error("существующий сертификат перевыпущен без необходимости")
	}
}

func TestReadInfoMissingFile(t *testing.T) {
	if _, err := ReadInfo(filepath.Join(t.TempDir(), "none.pem")); err == nil {
		t.Error("ожидалась ошибка для отсутствующего файла")
	}
}
