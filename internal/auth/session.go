package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Ошибки аутентификации.
var (
	ErrInvalidCredentials = errors.New("неверное имя пользователя или пароль")
	ErrTooManyAttempts    = errors.New("слишком много попыток входа, повторите позже")
	ErrNoSession          = errors.New("сессия не найдена")
	ErrCSRF               = errors.New("неверный CSRF-токен")
)

const (
	sessionCookie = "netmgr_session"
	maxSessions   = 64
)

// Session — данные активной сессии.
type Session struct {
	Token     string    `json:"-"`
	CSRF      string    `json:"csrf_token"`
	User      string    `json:"user"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
}

// Manager управляет сессиями и защитой от перебора пароля.
type Manager struct {
	mu       sync.Mutex
	user     string
	hash     string
	sessions map[string]*Session
	ttl      time.Duration
	attempts map[string]*attemptInfo
}

type attemptInfo struct {
	failures  int
	lockUntil time.Time
	lastTry   time.Time
}

// NewManager создаёт менеджер сессий с указанным временем жизни.
func NewManager(ttl time.Duration) *Manager {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Manager{
		sessions: make(map[string]*Session),
		ttl:      ttl,
		attempts: make(map[string]*attemptInfo),
	}
}

// SetCredentials обновляет учётные данные администратора.
func (m *Manager) SetCredentials(user, passwordHash string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.user = user
	m.hash = passwordHash
}

// Login проверяет учётные данные с ограничением числа попыток по IP.
// При успехе возвращает новую сессию.
func (m *Manager) Login(username, password, clientIP string) (*Session, error) {
	m.mu.Lock()
	expectedUser, passwordHash := m.user, m.hash
	if a := m.attempts[clientIP]; a != nil && time.Now().Before(a.lockUntil) {
		wait := time.Until(a.lockUntil).Round(time.Second)
		m.mu.Unlock()
		return nil, &RateLimitedError{Wait: wait}
	}
	m.mu.Unlock()

	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUser)) == 1
	passOK := VerifyPassword(password, passwordHash)
	if !userOK || !passOK {
		m.recordFailure(clientIP)
		return nil, ErrInvalidCredentials
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.attempts, clientIP)

	// Ограничение общего числа сессий: удаляем самую старую.
	for len(m.sessions) >= maxSessions {
		var oldestKey string
		var oldest time.Time
		for k, s := range m.sessions {
			if oldestKey == "" || s.CreatedAt.Before(oldest) {
				oldestKey, oldest = k, s.CreatedAt
			}
		}
		delete(m.sessions, oldestKey)
	}

	sess := &Session{
		Token:     randomToken(32),
		CSRF:      randomToken(32),
		User:      username,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}
	m.sessions[sess.Token] = sess
	return sess, nil
}

// RateLimitedError — ошибка превышения числа попыток входа.
type RateLimitedError struct {
	Wait time.Duration
}

func (e *RateLimitedError) Error() string {
	return ErrTooManyAttempts.Error()
}

func (m *Manager) recordFailure(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.attempts[ip]
	if a == nil {
		a = &attemptInfo{}
		m.attempts[ip] = a
	}
	a.failures++
	a.lastTry = time.Now()
	// 5 неудачных попыток — блокировка с экспоненциальным ростом.
	if a.failures >= 5 {
		shift := a.failures - 5
		if shift > 6 {
			shift = 6
		}
		a.lockUntil = time.Now().Add(time.Duration(1<<shift) * 30 * time.Second)
	}
}

// Get возвращает сессию по токену (с продлением активности).
func (m *Manager) Get(token string) (*Session, error) {
	if token == "" {
		return nil, ErrNoSession
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[token]
	if !ok {
		return nil, ErrNoSession
	}
	if time.Since(sess.LastSeen) > m.ttl {
		delete(m.sessions, token)
		return nil, ErrNoSession
	}
	if time.Since(sess.LastSeen) > time.Minute {
		sess.LastSeen = time.Now()
	}
	return sess, nil
}

// Revoke удаляет сессию.
func (m *Manager) Revoke(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
}

// PurgePeriodically очищает протухшие сессии и записи о попытках входа.
func (m *Manager) PurgePeriodically(stop <-chan struct{}) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			now := time.Now()
			m.mu.Lock()
			for k, s := range m.sessions {
				if now.Sub(s.LastSeen) > m.ttl {
					delete(m.sessions, k)
				}
			}
			for ip, a := range m.attempts {
				if now.Sub(a.lastTry) > 30*time.Minute && now.After(a.lockUntil) {
					delete(m.attempts, ip)
				}
			}
			m.mu.Unlock()
		}
	}
}

// CookieName — имя cookie сессии.
func CookieName() string { return sessionCookie }

// SetCookie устанавливает cookie сессии.
func SetCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

// ClearCookie удаляет cookie сессии.
func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// SessionFromRequest извлекает сессию из запроса.
func (m *Manager) SessionFromRequest(r *http.Request) (*Session, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, ErrNoSession
	}
	return m.Get(cookie.Value)
}

// TokenFromRequest возвращает токен сессии из запроса.
func TokenFromRequest(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// CheckCSRF проверяет заголовок X-CSRF-Token.
func CheckCSRF(sess *Session, r *http.Request) error {
	got := r.Header.Get("X-CSRF-Token")
	if sess == nil || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
		return ErrCSRF
	}
	return nil
}

// ClientIP выделяет IP клиента из запроса (без доверия к прокси-заголовкам).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
