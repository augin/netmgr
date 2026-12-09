// Package acme: минимальный клиент ACME (RFC 8555) с проверкой домена
// по HTTP-01. Только стандартная библиотека Go.
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Стандартные каталоги ACME.
const (
	// DirectoryLetsEncrypt — рабочий каталог Let's Encrypt.
	DirectoryLetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"
	// DirectoryLetsEncryptStaging — тестовый каталог Let's Encrypt.
	DirectoryLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Типы ключа.
const (
	KeyECDSA = "ecdsa"
	KeyRSA   = "rsa"
)

// Directory — оглавление ACME-сервера.
type Directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
}

// Client — клиент ACME.
type Client struct {
	DirectoryURL string
	Email        string
	Key          crypto.Signer // аккаунтовый ключ
	HTTP         *http.Client

	// SetChallenge регистрирует токен HTTP-01 для выдачи,
	// ClearChallenge убирает его.
	SetChallenge   func(token, keyAuth string)
	ClearChallenge func(token string)

	// Log пишет ход выдачи (может быть nil).
	Log func(format string, args ...any)

	kid   string // URL аккаунта после регистрации
	nonce string
	dir   Directory
}

// Error — ошибка сервера ACME.
type Error struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("ошибка ACME: %s", e.Detail)
}

// IsBadNonce сообщает, что ошибка — устаревший nonce.
func IsBadNonce(err error) bool {
	var e *Error
	if asError(err, &e) {
		return strings.HasSuffix(e.Type, ":badNonce")
	}
	return false
}

func asError(err error, target **Error) bool {
	for err != nil {
		if e, ok := err.(*Error); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func (c *Client) logf(format string, args ...any) {
	if c.Log != nil {
		c.Log(format, args...)
	}
}

// GenerateKey создаёт ключ по типу (ecdsa | rsa).
func GenerateKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case KeyRSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	default:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
}

// EncodeKeyPEM кодирует приватный ключ в PEM.
func EncodeKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// DecodeKeyPEM разбирает приватный ключ из PEM.
func DecodeKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("в файле нет PEM-блока")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Поддерживаем и SEC1 (EC) / PKCS#1 (RSA).
		if ec, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
			return ec, nil
		}
		if rsaKey, rsaErr := x509.ParsePKCS1PrivateKey(block.Bytes); rsaErr == nil {
			return rsaKey, nil
		}
		return nil, fmt.Errorf("разбор ключа: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("ключ не поддерживает подпись")
	}
	return signer, nil
}

// AccountKey загружает аккаунтовый ключ или создаёт новый.
func AccountKey(path, keyType string) (crypto.Signer, bool, error) {
	if data, err := os.ReadFile(path); err == nil {
		key, err := DecodeKeyPEM(data)
		if err == nil {
			return key, false, nil
		}
	}
	key, err := GenerateKey(keyType)
	if err != nil {
		return nil, false, err
	}
	pemData, err := EncodeKeyPEM(key)
	if err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// Register регистрирует аккаунт (или находит существующий по ключу).
// Возвращает URL аккаунта.
func (c *Client) Register(ctx context.Context) (string, error) {
	if err := c.discover(ctx); err != nil {
		return "", err
	}
	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if c.Email != "" {
		payload["contact"] = []string{"mailto:" + c.Email}
	}
	resp, _, err := c.post(ctx, c.dir.NewAccount, payload)
	if err != nil {
		// Аккаунт уже существует — запрашиваем его URL.
		var e *Error
		if asError(err, &e) && strings.HasSuffix(e.Type, ":accountAlreadyExists") {
			return c.findAccount(ctx)
		}
		return "", err
	}
	defer resp.Body.Close()
	kid := resp.Header.Get("Location")
	if kid == "" {
		return "", fmt.Errorf("сервер не вернул URL аккаунта")
	}
	c.kid = kid
	c.logf("аккаунт ACME зарегистрирован: %s", kid)
	return kid, nil
}

func (c *Client) findAccount(ctx context.Context) (string, error) {
	resp, _, err := c.post(ctx, c.dir.NewAccount, map[string]any{"onlyReturnExisting": true})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	kid := resp.Header.Get("Location")
	if kid == "" {
		return "", fmt.Errorf("существующий аккаунт не найден")
	}
	c.kid = kid
	return kid, nil
}

// Issue запрашивает сертификат для доменов и возвращает цепочку PEM
// и приватный ключ сертификата. Проверка домена — HTTP-01.
func (c *Client) Issue(ctx context.Context, domains []string, certKey crypto.Signer) (certPEM []byte, err error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("не указаны домены")
	}
	if c.kid == "" {
		if _, err := c.Register(ctx); err != nil {
			return nil, err
		}
	}

	// Заказ.
	identifiers := make([]map[string]string, 0, len(domains))
	for _, d := range domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	resp, body, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": identifiers})
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	var order struct {
		URL            string   `json:"-"`
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, fmt.Errorf("разбор заказа: %w", err)
	}
	orderURL := resp.Header.Get("Location")
	c.logf("заказ ACME создан: %s", orderURL)

	// Авторизации (проверка владения доменами).
	for _, authzURL := range order.Authorizations {
		if err := c.solveHTTP01(ctx, authzURL); err != nil {
			return nil, err
		}
	}

	// Финализация: CSR с новым ключом сертификата.
	csrDER, err := createCSR(domains, certKey)
	if err != nil {
		return nil, err
	}
	if _, _, err := c.post(ctx, order.Finalize, map[string]any{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}); err != nil {
		return nil, fmt.Errorf("финализация заказа: %w", err)
	}

	// Ожидание выдачи.
	for i := 0; i < 60; i++ {
		_, body, err := c.post(ctx, orderURL, "") // POST-as-GET
		if err != nil {
			return nil, err
		}
		var st struct {
			Status      string `json:"status"`
			Certificate string `json:"certificate"`
			Error       *Error `json:"error"`
		}
		if err := json.Unmarshal(body, &st); err != nil {
			return nil, fmt.Errorf("разбор статуса заказа: %w", err)
		}
		switch st.Status {
		case "valid":
			if st.Certificate == "" {
				return nil, fmt.Errorf("сертификат не выдан")
			}
			return c.download(ctx, st.Certificate)
		case "invalid":
			if st.Error != nil {
				return nil, st.Error
			}
			return nil, fmt.Errorf("заказ отклонён")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return nil, fmt.Errorf("превышено время ожидания выдачи сертификата")
}

// solveHTTP01 проходит проверку HTTP-01 одной авторизации.
func (c *Client) solveHTTP01(ctx context.Context, authzURL string) error {
	_, body, err := c.post(ctx, authzURL, "") // POST-as-GET
	if err != nil {
		return err
	}
	var authz struct {
		Status     string `json:"status"`
		Identifier struct {
			Value string `json:"value"`
		} `json:"identifier"`
		Challenges []struct {
			Type   string `json:"type"`
			URL    string `json:"url"`
			Token  string `json:"token"`
			Status string `json:"status"`
		} `json:"challenges"`
	}
	if err := json.Unmarshal(body, &authz); err != nil {
		return fmt.Errorf("разбор авторизации: %w", err)
	}
	if authz.Status == "valid" {
		return nil
	}

	var token, challengeURL string
	for _, ch := range authz.Challenges {
		if ch.Type == "http-01" {
			token, challengeURL = ch.Token, ch.URL
			break
		}
	}
	if token == "" {
		return fmt.Errorf("сервер не предложил проверку http-01 для %s", authz.Identifier.Value)
	}

	keyAuth := token + "." + c.thumbprint()
	if c.SetChallenge != nil {
		c.SetChallenge(token, keyAuth)
		defer c.ClearChallenge(token)
	}
	c.logf("проверка домена %s: http-01 (токен %s)", authz.Identifier.Value, token)

	if _, _, err := c.post(ctx, challengeURL, map[string]any{}); err != nil {
		return fmt.Errorf("подтверждение проверки: %w", err)
	}

	for i := 0; i < 60; i++ {
		_, body, err := c.post(ctx, authzURL, "")
		if err != nil {
			return err
		}
		var st struct {
			Status string `json:"status"`
			Error  *Error `json:"error"`
		}
		if err := json.Unmarshal(body, &st); err != nil {
			return fmt.Errorf("разбор статуса проверки: %w", err)
		}
		switch st.Status {
		case "valid":
			return nil
		case "invalid":
			if st.Error != nil {
				return fmt.Errorf("проверка домена %s не пройдена: %s", authz.Identifier.Value, st.Error.Detail)
			}
			return fmt.Errorf("проверка домена %s не пройдена", authz.Identifier.Value)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("превышено время проверки домена %s", authz.Identifier.Value)
}

func (c *Client) download(ctx context.Context, certURL string) ([]byte, error) {
	resp, body, err := c.post(ctx, certURL, "") // POST-as-GET
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		return nil, fmt.Errorf("сервер вернул некорректный сертификат")
	}
	c.logf("сертификат получен (%d байт)", len(body))
	return body, nil
}

// discover загружает оглавление ACME.
func (c *Client) discover(ctx context.Context) error {
	if c.dir.NewAccount != "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.DirectoryURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("загрузка оглавления %s: %w", c.DirectoryURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("оглавление: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, &c.dir); err != nil {
		return fmt.Errorf("разбор оглавления: %w", err)
	}
	c.takeNonce(resp)
	return nil
}

// post отправляет подписанный запрос (JWS) и возвращает ответ.
func (c *Client) post(ctx context.Context, url string, payload any) (*http.Response, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		resp, body, err := c.postOnce(ctx, url, payload)
		if err == nil {
			return resp, body, nil
		}
		lastErr = err
		if !IsBadNonce(err) {
			return nil, nil, err
		}
		c.logf("сервер запросил новый nonce, повтор запроса")
	}
	return nil, nil, lastErr
}

func (c *Client) postOnce(ctx context.Context, url string, payload any) (*http.Response, []byte, error) {
	if c.nonce == "" {
		if err := c.fetchNonce(ctx); err != nil {
			return nil, nil, err
		}
	}

	var payloadBytes []byte
	switch p := payload.(type) {
	case nil:
		payloadBytes = []byte{} // пустой payload = POST-as-GET
	case string:
		payloadBytes = []byte(p)
	default:
		data, err := json.Marshal(p)
		if err != nil {
			return nil, nil, err
		}
		payloadBytes = data
	}

	protected := map[string]any{
		"alg":   c.alg(),
		"nonce": c.nonce,
		"url":   url,
	}
	if c.kid != "" {
		protected["kid"] = c.kid
	} else {
		jwk, err := c.jwk()
		if err != nil {
			return nil, nil, err
		}
		protected["jwk"] = jwk
	}
	c.nonce = "" // nonce одноразовый

	protectedBytes, err := json.Marshal(protected)
	if err != nil {
		return nil, nil, err
	}
	signingInput := b64(protectedBytes) + "." + b64(payloadBytes)
	signature, err := c.sign([]byte(signingInput))
	if err != nil {
		return nil, nil, err
	}
	envelope, err := json.Marshal(map[string]string{
		"protected": b64(protectedBytes),
		"payload":   b64(payloadBytes),
		"signature": b64(signature),
	})
	if err != nil {
		return nil, nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(envelope))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("User-Agent", "netmgr-acme/1.0")
	req.Header.Set("Accept", "application/pem-certificate-chain")

	resp, err := c.http().Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("запрос к %s: %w", url, err)
	}
	c.takeNonce(resp)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, nil, err
	}

	if resp.StatusCode >= 400 {
		var e Error
		if json.Unmarshal(body, &e) == nil && e.Type != "" {
			return nil, nil, &e
		}
		return nil, nil, fmt.Errorf("HTTP %d от %s", resp.StatusCode, url)
	}
	return resp, body, nil
}

func (c *Client) fetchNonce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("запрос nonce: %w", err)
	}
	defer resp.Body.Close()
	c.takeNonce(resp)
	if c.nonce == "" {
		return fmt.Errorf("сервер не выдал nonce")
	}
	return nil
}

func (c *Client) takeNonce(resp *http.Response) {
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		c.nonce = n
	}
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) alg() string {
	switch c.Key.(type) {
	case *rsa.PrivateKey:
		return "RS256"
	default:
		return "ES256"
	}
}

// jwk формирует открытый ключ в формате JWK.
func (c *Client) jwk() (map[string]any, error) {
	return jwkFor(c.Key)
}

// thumbprint возвращает JWK-отпечаток ключа (SHA-256, base64url).
func (c *Client) thumbprint() string {
	jwk, err := jwkFor(c.Key)
	if err != nil {
		return ""
	}
	// Канонический JSON: ключи по алфавиту — json.Marshal сортирует ключи map.
	data, _ := json.Marshal(jwk)
	sum := sha256.Sum256(data)
	return b64(sum[:])
}

func jwkFor(key crypto.Signer) (map[string]any, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return map[string]any{
			"crv": "P-256",
			"kty": "EC",
			"x":   b64(padded(k.X.Bytes(), 32)),
			"y":   b64(padded(k.Y.Bytes(), 32)),
		}, nil
	case *rsa.PrivateKey:
		return map[string]any{
			"e":   b64(bigEndianBytes(k.E)),
			"kty": "RSA",
			"n":   b64(k.N.Bytes()),
		}, nil
	default:
		return nil, fmt.Errorf("неподдерживаемый тип ключа %T", key)
	}
}

// sign подписывает данные в формате JWS.
func (c *Client) sign(signingInput []byte) ([]byte, error) {
	switch k := c.Key.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(signingInput)
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return nil, err
		}
		// JWS требует фиксированные R||S, а не ASN.1.
		return append(padded(r.Bytes(), 32), padded(s.Bytes(), 32)...), nil
	case *rsa.PrivateKey:
		digest := sha256.Sum256(signingInput)
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	default:
		return nil, fmt.Errorf("неподдерживаемый тип ключа %T", c.Key)
	}
}

// createCSR создаёт CSR для доменов.
func createCSR(domains []string, key crypto.Signer) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

func b64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func padded(data []byte, size int) []byte {
	if len(data) >= size {
		return data
	}
	out := make([]byte, size)
	copy(out[size-len(data):], data)
	return out
}

func bigEndianBytes(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte(v & 0xff)}, out...)
		v >>= 8
	}
	return out
}
