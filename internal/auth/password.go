// Package auth: хеширование паролей, сессии, защита от перебора.
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	// pbkdf2Iterations — число итераций PBKDF2-SHA256 (рекомендация OWASP).
	pbkdf2Iterations = 600000
	saltLen          = 16
	keyLen           = 32
	hashPrefix       = "pbkdf2_sha256"
)

// HashPassword возвращает хеш вида pbkdf2_sha256$600000$<salt>$<hash>.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("пароль не может быть пустым")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("генерация соли: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, keyLen)
	if err != nil {
		return "", fmt.Errorf("хеширование пароля: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s",
		hashPrefix,
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword проверяет пароль по хешу, полученному из HashPassword.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != hashPrefix {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters <= 0 || iters > 10_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iters, len(want))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want) && subtle.ConstantTimeCompare(got, want) == 1
}

// GeneratePassword создаёт случайный пароль заданной длины.
// Алфавит исключает похожие символы (0/O, 1/l/I) для удобства ввода.
func GeneratePassword(length int) (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_"
	if length < 12 {
		length = 12
	}
	out := make([]byte, length)
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("генерация пароля: %w", err)
	}
	for i := range out {
		out[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(out), nil
}

// GeneratePasswordHash создаёт случайный пароль и его хеш
// (используется при первом запуске).
func GeneratePasswordHash() (password, hash string, err error) {
	password, err = GeneratePassword(20)
	if err != nil {
		return "", "", err
	}
	hash, err = HashPassword(password)
	if err != nil {
		return "", "", err
	}
	return password, hash, nil
}
