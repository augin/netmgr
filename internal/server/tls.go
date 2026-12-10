package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netmgr/internal/acme"
	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/tlscert"
)

// certReloader — горячая замена TLS-сертификата без перезапуска службы.
type certReloader struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

// GetCertificate отдаёт текущий сертификат (tls.Config.GetCertificate).
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("TLS-сертификат не загружен")
	}
	return r.cert, nil
}

// Load подменяет текущий сертификат.
func (r *certReloader) Load(certPath, keyPath string) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("загрузка сертификата %s: %w", certPath, err)
	}
	r.mu.Lock()
	r.cert = &cert
	r.mu.Unlock()
	return nil
}

// acmeChallengePrefix — путь проверки домена ACME (HTTP-01).
const acmeChallengePrefix = "/.well-known/acme-challenge/"

func (s *Server) setChallenge(token, content string) {
	s.challengesMu.Lock()
	defer s.challengesMu.Unlock()
	s.challenges[token] = content
}

func (s *Server) clearChallenge(token string) {
	s.challengesMu.Lock()
	defer s.challengesMu.Unlock()
	delete(s.challenges, token)
}

func (s *Server) lookupChallenge(token string) (string, bool) {
	s.challengesMu.Lock()
	defer s.challengesMu.Unlock()
	content, ok := s.challenges[token]
	return content, ok
}

// serveACMEChallenge обслуживает проверку домена ACME на HTTP-порту.
// Возвращает true, если запрос был обработан.
func (s *Server) serveACMEChallenge(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, acmeChallengePrefix)
	content, ok := s.lookupChallenge(token)
	if !ok {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
	return true
}

// httpHandler — обработчик HTTP-порта: проверки ACME, остальное — редирект.
func (s *Server) httpHandler() http.Handler {
	redirect := s.redirectToHTTPS()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.serveACMEChallenge(w, r) {
			return
		}
		redirect.ServeHTTP(w, r)
	})
}

// issueACME запускает выпуск сертификата для настроенных доменов
// и горячо подменяет его в службе.
func (s *Server) issueACME(domains []string) (*tlscert.Info, error) {
	ac := s.cfg.ACME
	accountKey, created, err := acme.AccountKey(ac.AccountKey, ac.KeyType)
	if err != nil {
		s.noteACMEError(fmt.Errorf("аккаунтовый ключ: %w", err))
		return nil, err
	}
	if created {
		s.audit.Log("system", "-", "acme.account_key", "создан новый аккаунтовый ключ")
	}

	client := &acme.Client{
		DirectoryURL:   ac.Directory,
		Email:          ac.Email,
		Key:            accountKey,
		SetChallenge:   s.setChallenge,
		ClearChallenge: s.clearChallenge,
		Log: func(format string, args ...any) {
			s.audit.Log("system", "-", "acme", fmt.Sprintf(format, args...))
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	certKey, err := acme.GenerateKey(ac.KeyType)
	if err != nil {
		s.noteACMEError(err)
		return nil, err
	}
	certPEM, err := client.Issue(ctx, domains, certKey)
	if err != nil {
		s.noteACMEError(err)
		return nil, err
	}
	keyPEM, err := acme.EncodeKeyPEM(certKey)
	if err != nil {
		s.noteACMEError(err)
		return nil, err
	}

	for _, path := range []string{ac.CertFile, ac.KeyFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			s.noteACMEError(err)
			return nil, err
		}
	}
	if err := os.WriteFile(ac.CertFile, certPEM, 0644); err != nil {
		s.noteACMEError(err)
		return nil, err
	}
	if err := os.WriteFile(ac.KeyFile, keyPEM, 0600); err != nil {
		s.noteACMEError(err)
		return nil, err
	}

	s.cfg.ACME.LastIssue = time.Now().Format(time.RFC3339)
	s.cfg.ACME.LastError = ""
	if err := s.saveConfig(); err != nil {
		log.Printf("сохранение состояния ACME: %v", err)
	}

	if s.cfg.TLSMode == config.TLSModeACME {
		if err := s.reloader.Load(ac.CertFile, ac.KeyFile); err != nil {
			s.noteACMEError(err)
			return nil, err
		}
	}
	s.audit.Log("system", "-", "acme.issue", strings.Join(domains, ", "))
	return tlscert.ReadInfo(ac.CertFile)
}

func (s *Server) noteACMEError(err error) {
	s.cfg.ACME.LastError = fmt.Sprintf("%s: %v", time.Now().Format("02.01.2006 15:04"), err)
	if serr := s.saveConfig(); serr != nil {
		log.Printf("сохранение состояния ACME: %v", serr)
	}
	s.audit.Log("system", "-", "acme.error", err.Error())
}

// tlsRenewLoop периодически проверяет срок действия сертификата
// и продлевает его в режиме ACME при необходимости.
func (s *Server) tlsRenewLoop(stop <-chan struct{}) {
	check := func() {
		if s.cfg.TLSMode != config.TLSModeACME || !s.cfg.ACME.AutoRenew {
			return
		}
		info, err := tlscert.ReadInfo(s.cfg.ACME.CertFile)
		if err != nil {
			return
		}
		if info.DaysLeft > s.cfg.ACME.RenewDays {
			return
		}
		s.audit.Log("system", "-", "acme.renew",
			fmt.Sprintf("сертификат истекает через %d дн., продление", info.DaysLeft))
		if _, err := s.issueACME(s.cfg.ACME.Domains); err != nil {
			s.audit.Log("system", "-", "acme.renew.failed", err.Error())
		}
	}

	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			check()
		}
	}
}

// --- API ---

// handleTLSGet возвращает сведения о TLS-сертификате и настройки ACME.
func (s *Server) handleTLSGet(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"mode":     s.cfg.TLSMode,
		"acme":     s.cfg.ACME,
		"tls_cert": s.cfg.TLSCert,
		"tls_key":  s.cfg.TLSKey,
	}
	certPath, _ := s.cfg.ActiveTLS()
	if info, err := tlscert.ReadInfo(certPath); err == nil {
		resp["cert"] = info
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleTLSPut сохраняет настройки TLS и перечитывает сертификат.
func (s *Server) handleTLSPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode    string            `json:"mode"`
		ACME    config.ACMEConfig `json:"acme"`
		TLSCert string            `json:"tls_cert"`
		TLSKey  string            `json:"tls_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Сведения о последних попытках выпуска и пути к файлам сохраняем.
	req.ACME.LastError = s.cfg.ACME.LastError
	req.ACME.LastIssue = s.cfg.ACME.LastIssue
	def := config.Default().ACME
	if req.ACME.AccountKey == "" {
		req.ACME.AccountKey = def.AccountKey
	}
	if req.ACME.CertFile == "" {
		req.ACME.CertFile = def.CertFile
	}
	if req.ACME.KeyFile == "" {
		req.ACME.KeyFile = def.KeyFile
	}
	if req.TLSCert != "" {
		s.cfg.TLSCert = req.TLSCert
	}
	if req.TLSKey != "" {
		s.cfg.TLSKey = req.TLSKey
	}

	s.cfg.TLSMode = req.Mode
	s.cfg.ACME = req.ACME
	if err := s.cfg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Перечитываем активный сертификат; для self-signed/custom он создаётся.
	certPath, keyPath := s.cfg.ActiveTLS()
	if s.cfg.TLSMode != config.TLSModeACME {
		if err := tlscert.Ensure(s.cfg.TLSCert, s.cfg.TLSKey); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := s.reloader.Load(certPath, keyPath); err != nil {
		if s.cfg.TLSMode == config.TLSModeACME {
			// Сертификат ACME ещё не выдан — остаётся текущий.
			s.audit.Log("system", "-", "tls.reload", err.Error())
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "tls.set",
		fmt.Sprintf("mode=%s domains=%s", s.cfg.TLSMode, strings.Join(s.cfg.ACME.Domains, ",")))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": s.cfg.TLSMode})
}

// handleTLSIssue запускает выпуск сертификата ACME.
func (s *Server) handleTLSIssue(w http.ResponseWriter, r *http.Request) {
	if s.cfg.TLSMode != config.TLSModeACME {
		writeError(w, http.StatusBadRequest, "выпуск сертификата доступен в режиме ACME (Let's Encrypt)")
		return
	}
	info, err := s.issueACME(s.cfg.ACME.Domains)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cert": info,
		"acme": s.cfg.ACME,
	})
}
