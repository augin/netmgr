package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockACME — минимальный сервер ACME для проверки полного цикла выдачи.
type mockACME struct {
	t      *testing.T
	server *httptest.Server

	mu         sync.Mutex
	usedNonces map[string]bool
	accountKey *ecdsa.PublicKey
	accountURL string

	challengePosted bool
	badNonceOnce    bool
	orderFinalized  bool
	certPEM         []byte
	domains         []string
	lastPayload     []byte
}

func newMockACME(t *testing.T) *mockACME {
	m := &mockACME{t: t, usedNonces: map[string]bool{}}

	// Тестовая цепочка сертификатов.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	m.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", m.handleDirectory)
	mux.HandleFunc("/new-nonce", m.handleNonce)
	mux.HandleFunc("/new-acct", m.handleAccount)
	mux.HandleFunc("/new-order", m.handleOrder)
	mux.HandleFunc("/authz/1", m.handleAuthz)
	mux.HandleFunc("/chal/1", m.handleChallenge)
	mux.HandleFunc("/finalize/1", m.handleFinalize)
	mux.HandleFunc("/order/1", m.handleOrderStatus)
	mux.HandleFunc("/cert/1", m.handleCert)
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockACME) handleDirectory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"newNonce":   m.server.URL + "/new-nonce",
		"newAccount": m.server.URL + "/new-acct",
		"newOrder":   m.server.URL + "/new-order",
	})
}

func (m *mockACME) handleNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", m.issueNonce())
	w.WriteHeader(http.StatusOK)
}

func (m *mockACME) issueNonce() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	nonce := fmt.Sprintf("nonce-%d", len(m.usedNonces)+1)
	m.usedNonces[nonce] = true // true = выдан, не использован
	return nonce
}

func (m *mockACME) handleAccount(w http.ResponseWriter, r *http.Request) {
	protected, payload := m.verifyJWS(r)
	if _, ok := protected["jwk"]; !ok {
		m.t.Error("регистрация аккаунта должна использовать jwk")
	}
	var req struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	_ = json.Unmarshal(payload, &req)
	m.mu.Lock()
	m.accountURL = m.server.URL + "/acct/1"
	m.mu.Unlock()
	w.Header().Set("Location", m.accountURL)
	if req.OnlyReturnExisting {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"status": "valid"})
}

func (m *mockACME) handleOrder(w http.ResponseWriter, r *http.Request) {
	protected, payload := m.verifyJWS(r)
	if _, ok := protected["kid"]; !ok {
		m.t.Error("создание заказа должно использовать kid")
	}
	var req struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	_ = json.Unmarshal(payload, &req)
	for _, id := range req.Identifiers {
		m.domains = append(m.domains, id.Value)
	}
	w.Header().Set("Location", m.server.URL+"/order/1")
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         "pending",
		"authorizations": []string{m.server.URL + "/authz/1"},
		"finalize":       m.server.URL + "/finalize/1",
	})
}

func (m *mockACME) handleAuthz(w http.ResponseWriter, r *http.Request) {
	m.verifyJWS(r)
	m.mu.Lock()
	posted := m.challengePosted
	m.mu.Unlock()
	status := "pending"
	if posted {
		status = "valid"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     status,
		"identifier": map[string]string{"type": "dns", "value": "example.com"},
		"challenges": []map[string]any{
			{"type": "http-01", "url": m.server.URL + "/chal/1", "token": "tok123", "status": status},
		},
	})
}

func (m *mockACME) handleChallenge(w http.ResponseWriter, r *http.Request) {
	protected, _ := m.verifyJWS(r)
	if _, ok := protected["kid"]; !ok {
		m.t.Error("подтверждение проверки должно использовать kid")
	}
	m.mu.Lock()
	once := m.badNonceOnce
	if once {
		m.badNonceOnce = false
	} else {
		m.challengePosted = true
	}
	m.mu.Unlock()

	if once {
		// Проверяем, что клиент повторяет запрос с новым nonce.
		w.Header().Set("Replay-Nonce", m.issueNonce())
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"type":   "urn:ietf:params:acme:error:badNonce",
			"detail": "stale nonce",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "processing"})
}

func (m *mockACME) handleFinalize(w http.ResponseWriter, r *http.Request) {
	m.verifyJWS(r)
	var req struct {
		CSR string `json:"csr"`
	}
	_ = json.Unmarshal(m.lastPayload, &req)
	der, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		m.t.Errorf("некорректный CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		m.t.Errorf("разбор CSR: %v", err)
	} else if err := csr.CheckSignature(); err != nil {
		m.t.Errorf("подпись CSR: %v", err)
	}
	m.mu.Lock()
	m.orderFinalized = true
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"status": "processing"})
}

func (m *mockACME) handleOrderStatus(w http.ResponseWriter, r *http.Request) {
	m.verifyJWS(r)
	m.mu.Lock()
	done := m.orderFinalized
	m.mu.Unlock()
	resp := map[string]any{"status": "pending"}
	if done {
		resp = map[string]any{"status": "valid", "certificate": m.server.URL + "/cert/1"}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mockACME) handleCert(w http.ResponseWriter, r *http.Request) {
	m.verifyJWS(r)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(m.certPEM)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// verifyJWS проверяет конверт JWS: подпись, свежесть nonce, структуру.
func (m *mockACME) verifyJWS(r *http.Request) (map[string]any, []byte) {
	m.t.Helper()
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &env); err != nil {
		m.t.Errorf("конверт JWS: %v", err)
		return nil, nil
	}
	protRaw, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		m.t.Errorf("protected: %v", err)
		return nil, nil
	}
	var protected map[string]any
	_ = json.Unmarshal(protRaw, &protected)
	payload, _ := base64.RawURLEncoding.DecodeString(env.Payload)

	m.mu.Lock()
	m.lastPayload = payload
	m.mu.Unlock()

	// Nonce должен быть выдан этим сервером и не использоваться повторно.
	nonce, _ := protected["nonce"].(string)
	m.mu.Lock()
	if !m.usedNonces[nonce] {
		m.t.Errorf("использован неизвестный nonce %q", nonce)
	}
	delete(m.usedNonces, nonce)
	m.mu.Unlock()

	// Проверка подписи ES256 (R||S).
	sig, _ := base64.RawURLEncoding.DecodeString(env.Signature)
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	var pub *ecdsa.PublicKey
	if jwkRaw, ok := protected["jwk"].(map[string]any); ok {
		x, _ := base64.RawURLEncoding.DecodeString(jwkRaw["x"].(string))
		y, _ := base64.RawURLEncoding.DecodeString(jwkRaw["y"].(string))
		pub = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
	} else {
		m.mu.Lock()
		pub = m.accountKey
		m.mu.Unlock()
	}
	if pub == nil {
		m.t.Error("не удалось определить ключ подписи")
		return protected, payload
	}
	if len(sig) != 64 {
		m.t.Errorf("подпись ES256 должна быть 64 байта, получено %d", len(sig))
		return protected, payload
	}
	rVal := new(big.Int).SetBytes(sig[:32])
	sVal := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rVal, sVal) {
		m.t.Error("подпись JWS не подтверждена")
	}

	// Запоминаем ключ аккаунта для проверки запросов по kid.
	if jwkRaw, ok := protected["jwk"].(map[string]any); ok {
		x, _ := base64.RawURLEncoding.DecodeString(jwkRaw["x"].(string))
		y, _ := base64.RawURLEncoding.DecodeString(jwkRaw["y"].(string))
		m.mu.Lock()
		m.accountKey = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
		m.mu.Unlock()
	}
	return protected, payload
}

func TestIssueFlow(t *testing.T) {
	m := newMockACME(t)
	m.badNonceOnce = true // проверяем повтор запроса при устаревшем nonce

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certKey, err := GenerateKey(KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}

	challenges := map[string]string{}
	client := &Client{
		DirectoryURL: m.server.URL + "/directory",
		Email:        "admin@example.com",
		Key:          key,
		SetChallenge: func(token, keyAuth string) {
			challenges[token] = keyAuth
		},
		ClearChallenge: func(token string) {
			delete(challenges, token)
		},
	}

	certPEM, err := client.Issue(context.Background(), []string{"example.com"}, certKey)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !strings.Contains(string(certPEM), "BEGIN CERTIFICATE") {
		t.Errorf("сертификат не получен: %q", certPEM)
	}
	if len(challenges) != 0 {
		t.Errorf("токены проверок не убраны: %v", challenges)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.challengePosted || !m.orderFinalized {
		t.Errorf("цикл выдачи неполный: challenge=%v finalize=%v", m.challengePosted, m.orderFinalized)
	}
	if len(m.domains) != 1 || m.domains[0] != "example.com" {
		t.Errorf("домены заказа: %v", m.domains)
	}
}

func TestKeyEncodingRoundTrip(t *testing.T) {
	key, err := GenerateKey(KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeKeyPEM(data)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Public().(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Error("ключ изменился после кодирования")
	}
}

func TestThumbprintStable(t *testing.T) {
	key, err := GenerateKey(KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Key: key}
	tp := c.thumbprint()
	if tp == "" || tp != c.thumbprint() {
		t.Errorf("нестабильный отпечаток ключа: %q", tp)
	}
}
