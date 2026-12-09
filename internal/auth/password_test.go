package auth

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2_sha256$600000$") {
		t.Errorf("неожиданный формат хеша: %s", hash)
	}
	if !VerifyPassword("correct horse battery staple", hash) {
		t.Error("верный пароль не принят")
	}
	if VerifyPassword("wrong password", hash) {
		t.Error("неверный пароль принят")
	}
	// Повторное хеширование даёт другой хеш (случайная соль).
	hash2, _ := HashPassword("correct horse battery staple")
	if hash == hash2 {
		t.Error("хеши совпадают — соль не генерируется")
	}
}

func TestVerifyMalformed(t *testing.T) {
	for _, h := range []string{
		"",
		"bcrypt$10$abc$def",
		"pbkdf2_sha256$abc$c2FsdA$aGFzaA",
		"pbkdf2_sha256$1$!!!$!!!",
		"pbkdf2_sha256$600000$c2FsdA",
	} {
		if VerifyPassword("x", h) {
			t.Errorf("испорченный хеш %q принят", h)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	p1, err := GeneratePassword(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(p1) != 20 {
		t.Errorf("длина пароля %d", len(p1))
	}
	p2, _ := GeneratePassword(20)
	if p1 == p2 {
		t.Error("сгенерированные пароли совпадают")
	}
	short, _ := GeneratePassword(5)
	if len(short) < 12 {
		t.Errorf("слишком короткий пароль: %d", len(short))
	}
}

func TestSessionLifecycle(t *testing.T) {
	m := NewManager(0)
	m.SetCredentials("admin", mustHash(t, "secretpassword1"))

	if _, err := m.Login("admin", "wrongpassword", "192.0.2.1"); err == nil {
		t.Error("неверный пароль принят")
	}
	sess, err := m.Login("admin", "secretpassword1", "192.0.2.1")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if sess.Token == "" || sess.CSRF == "" {
		t.Error("пустые токены сессии")
	}
	got, err := m.Get(sess.Token)
	if err != nil || got.User != "admin" {
		t.Errorf("Get: %v %+v", err, got)
	}
	m.Revoke(sess.Token)
	if _, err := m.Get(sess.Token); err == nil {
		t.Error("отозванная сессия работает")
	}
}

func TestLoginRateLimit(t *testing.T) {
	m := NewManager(0)
	m.SetCredentials("admin", mustHash(t, "secretpassword1"))

	var lastErr error
	for i := 0; i < 6; i++ {
		_, lastErr = m.Login("admin", "wrong", "192.0.2.2")
	}
	if lastErr == nil {
		t.Fatal("ожидалась блокировка")
	}
	if _, ok := lastErr.(*RateLimitedError); !ok {
		t.Errorf("ожидалась ошибка RateLimitedError, получено %T: %v", lastErr, lastErr)
	}
	// Даже верный пароль во время блокировки не должен проходить.
	if _, err := m.Login("admin", "secretpassword1", "192.0.2.2"); err == nil {
		t.Error("вход разрешён во время блокировки")
	}
	// Другой IP блокировка не касается.
	if _, err := m.Login("admin", "secretpassword1", "192.0.2.3"); err != nil {
		t.Errorf("другой IP заблокирован: %v", err)
	}
}

func mustHash(t *testing.T, password string) string {
	t.Helper()
	h, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
