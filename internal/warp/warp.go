// Package warp — учётная запись Cloudflare WARP: регистрация через API,
// хранение и сборка конфигурации WireGuard. Перенос функционала warpscout
// из hoaxisr/awg-manager (account.go) на стандартную библиотеку.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netmgr/internal/signature"
	"netmgr/internal/vpn"
)

const (
	// apiBase — API Cloudflare WARP: домен api.devices.cloudflare.com (v0a4005)
	// не режется ТСПУ на прямом WAN большинства провайдеров РФ, в отличие от
	// устаревшего api.cloudflareclient.com; при сбое прямого доступа
	// Register перебирает и запасной хост.
	apiBase       = "https://api.devices.cloudflare.com/v0a4005"
	apiBaseAlt    = "https://api.cloudflareclient.com/v0a4005"
	apiClientVer  = "a-6.11-2223"
	apiUserAgent  = "okhttp/3.12.1"
	apiMaxBody    = 64 << 10
	apiReqTimeout = 15 * time.Second

	// WarpPeerPublicKey — публичный ключ пира WARP по умолчанию.
	WarpPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	// DefaultEndpoint — штатный адрес подключения WARP.
	DefaultEndpoint = "engage.cloudflareclient.com:2408"
)

// FilePath — файл учётной записи (содержит приватный ключ, права 0600).
var FilePath = "/var/lib/netmgr/warp.json"

// apiBasePrimary и apiBaseFallback переопределяются в тестах.
var (
	apiBasePrimary  = apiBase
	apiBaseFallback = apiBaseAlt
)

// Account — учётная запись WARP. PrivateKey и Token не покидают сервер
// (кроме скачивания .conf).
type Account struct {
	ID            string       `json:"id"`
	Token         string       `json:"token"`
	PrivateKey    string       `json:"private_key"`
	PublicKey     string       `json:"public_key"`
	PeerPublicKey string       `json:"peer_public_key"`
	AddressV4     string       `json:"address_v4"`
	AddressV6     string       `json:"address_v6,omitempty"`
	ClientID      string       `json:"client_id,omitempty"`
	AccountType   string       `json:"account_type,omitempty"`
	WarpPlus      bool         `json:"warp_plus"`
	Imported      bool         `json:"imported,omitempty"`
	Endpoint      string       `json:"endpoint,omitempty"`
	Obfs          *AccountObfs `json:"obfs,omitempty"`
	CreatedAt     time.Time    `json:"created_at"`
}

// SetAPIBases подменяет базовые URL API Cloudflare (для тестов других
// пакетов); возвращает функцию восстановления.
func SetAPIBases(primary, fallback string) func() {
	oldP, oldF := apiBasePrimary, apiBaseFallback
	apiBasePrimary, apiBaseFallback = primary, fallback
	return func() { apiBasePrimary, apiBaseFallback = oldP, oldF }
}

// GenerateKeyPair — пара X25519 в base64 (формат WireGuard).
func GenerateKeyPair() (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicKeyOf выводит публичный ключ из приватного.
func PublicKeyOf(priv string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(raw) != 32 {
		return "", errors.New("некорректный приватный ключ")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// regResponse — ответ POST /reg API Cloudflare.
type regResponse struct {
	ID          string      `json:"id"`
	Token       string      `json:"token"`
	WarpEnabled bool        `json:"warp_enabled"`
	Account     accountMeta `json:"account"`
	Config      struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

type accountMeta struct {
	AccountType string `json:"account_type"`
	WarpPlus    bool   `json:"warp_plus"`
	License     string `json:"license"`
	Quota       int64  `json:"quota"`
	PremiumData int64  `json:"premium_data"`
}

// isWarpPlus учитывает особенность v0a4005: у бесплатных учёток поле
// warp_plus приходит равным true при account_type="free" и нулевых квотах.
func (m accountMeta) isWarpPlus() bool {
	if m.Quota > 0 || m.PremiumData > 0 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(m.AccountType)) {
	case "":
		return m.WarpPlus
	case "free":
		return false
	default:
		return true
	}
}

// apiStatusError — HTTP-ошибка ответа самого Cloudflare (не сбой сети);
// CFCode/CFMessage — первая ошибка из конверта errors[] ответа.
type apiStatusError struct {
	Code      int
	Body      string
	CFCode    int
	CFMessage string
}

func (e *apiStatusError) Error() string {
	return fmt.Sprintf("Cloudflare API: HTTP %d: %s", e.Code, e.Body)
}

// apiDo выполняет запрос к API и разбирает ответ.
// parseCFEnvelope достаёт первую ошибку из конверта errors[] ответа.
func parseCFEnvelope(raw []byte) (int, string) {
	var env struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Errors) == 0 {
		return 0, ""
	}
	return env.Errors[0].Code, strings.TrimSpace(env.Errors[0].Message)
}

// apiDoBody выполняет запрос и возвращает тело ответа — для ответов,
// которые разбираются вручную (лицензия, метаданные).
func apiDoBody(ctx context.Context, client *http.Client, method, url, token string, body any) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(ctx, apiReqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("CF-Client-Version", apiClientVer)
	req.Header.Set("User-Agent", apiUserAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare API: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, apiMaxBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		cfCode, cfMsg := parseCFEnvelope(data)
		return nil, &apiStatusError{
			Code: resp.StatusCode, Body: msg, CFCode: cfCode, CFMessage: cfMsg,
		}
	}
	return data, nil
}

// apiDo — запрос с автоматическим разбором ответа в out.
func apiDo(ctx context.Context, client *http.Client, method, url, token string, body any, out any) error {
	data, err := apiDoBody(ctx, client, method, url, token, body)
	if err != nil {
		return err
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("Cloudflare API: разбор ответа: %w", err)
		}
	}
	return nil
}

// Register регистрирует новую учётную запись WARP: POST /reg +
// PATCH /reg/{id} {"warp_enabled": true}. При недоступности основного
// хоста повторяет через запасной.
func Register(ctx context.Context, client *http.Client) (*Account, error) {
	var lastErr error
	for _, base := range []string{apiBasePrimary, apiBaseFallback} {
		if base == "" {
			continue
		}
		a, err := registerWithBase(ctx, client, base)
		if err == nil {
			return a, nil
		}
		// Ответ самого Cloudflare (4xx) запасной хост не исправит —
		// пробуем его только при сетевых сбоях.
		var se *apiStatusError
		if errors.As(err, &se) {
			return nil, err
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("Cloudflare API недоступен")
	}
	return nil, lastErr
}

func registerWithBase(ctx context.Context, client *http.Client, base string) (*Account, error) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	var r regResponse
	if err := apiDo(ctx, client, http.MethodPost, base+"/reg", "",
		map[string]string{"key": pub}, &r); err != nil {
		return nil, err
	}
	if r.ID == "" || r.Token == "" {
		return nil, errors.New("Cloudflare API: в ответе нет id/token")
	}
	if !r.WarpEnabled {
		var patched regResponse
		if err := apiDo(ctx, client, http.MethodPatch, base+"/reg/"+r.ID, r.Token,
			map[string]bool{"warp_enabled": true}, &patched); err != nil {
			return nil, err
		}
		if len(patched.Config.Peers) > 0 {
			patched.ID, patched.Token = r.ID, r.Token
			r = patched
		}
	}
	acc, err := accountFromRegResp(r, priv, pub)
	if err != nil {
		return nil, err
	}
	// Конфиги клиентов должны содержать обфускацию.
	acc.Obfs = DefaultObfs()
	return acc, nil
}

func accountFromRegResp(r regResponse, priv, pub string) (*Account, error) {
	peer := WarpPeerPublicKey
	if len(r.Config.Peers) > 0 && r.Config.Peers[0].PublicKey != "" {
		peer = r.Config.Peers[0].PublicKey
	}
	v4 := r.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	host4, prefix4, err := parseAddrPrefix(v4, 32)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare API: некорректный IPv4-адрес: %w", err)
	}
	v4 = host4 + prefix4
	v6 := r.Config.Interface.Addresses.V6
	if v6 != "" {
		host6, prefix6, err := parseAddrPrefix(v6, 128)
		if err != nil {
			return nil, fmt.Errorf("Cloudflare API: некорректный IPv6-адрес: %w", err)
		}
		v6 = host6 + prefix6
	}
	return &Account{
		ID: r.ID, Token: r.Token, PrivateKey: priv, PublicKey: pub,
		PeerPublicKey: peer, AddressV4: v4, AddressV6: v6,
		ClientID: r.Config.ClientID, AccountType: r.Account.AccountType,
		WarpPlus:  r.Account.isWarpPlus(),
		Endpoint:  DefaultEndpoint,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// parseAddrPrefix дополняет адрес префиксом, если он не указан.
func parseAddrPrefix(addr string, bits int) (host, prefix string, err error) {
	if i := strings.Index(addr, "/"); i >= 0 {
		return addr[:i], addr[i:], nil
	}
	return addr, fmt.Sprintf("/%d", bits), nil
}

// Import собирает учётную запись из готовой конфигурации WireGuard/WARP
// (текст .conf, например из приложения 1.1.1.1).
func Import(text string) (*Account, error) {
	t, err := vpn.Parse(text)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(t.PrivateKey) == "" {
		return nil, errors.New("в конфигурации нет приватного ключа")
	}
	pub, err := PublicKeyOf(t.PrivateKey)
	if err != nil {
		return nil, err
	}
	peer := ""
	endpoint := ""
	for _, p := range t.Peers {
		if p.PublicKey != "" {
			peer = p.PublicKey
		}
		if p.Endpoint != "" {
			endpoint = p.Endpoint
		}
	}
	if peer == "" {
		return nil, errors.New("в конфигурации нет пира")
	}
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	// Адрес клиента — из Address интерфейса (первый v4, первый v6).
	v4, v6 := "", ""
	for _, part := range strings.Split(t.Address, ",") {
		addr := strings.TrimSpace(part)
		if addr == "" {
			continue
		}
		host, prefix, err := parseAddrPrefix(addr, 32)
		if err != nil {
			continue
		}
		if strings.Contains(host, ":") {
			if v6 == "" {
				_, p6, _ := parseAddrPrefix(addr, 128)
				v6 = host + p6
			}
		} else if v4 == "" {
			v4 = host + prefix
		}
	}
	if v4 == "" && v6 == "" {
		return nil, errors.New("в конфигурации нет адреса интерфейса")
	}
	return &Account{
		PrivateKey:    strings.TrimSpace(t.PrivateKey),
		PublicKey:     pub,
		PeerPublicKey: peer,
		AddressV4:     v4,
		AddressV6:     v6,
		Endpoint:      endpoint,
		Imported:      true,
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// Conf собирает конфигурацию WireGuard для клиента WARP.
func (a *Account) Conf() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", a.PrivateKey)
	addr := strings.TrimSpace(a.AddressV4)
	if a.AddressV6 != "" {
		if addr != "" {
			addr += ", "
		}
		addr += a.AddressV6
	}
	fmt.Fprintf(&b, "Address = %s\n", addr)
	b.WriteString("DNS = 1.1.1.1\n")
	if o := a.Obfs; o != nil {
		fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\n",
			o.Jc, o.Jmin, o.Jmax)
		for i, sig := range []string{o.I1, o.I2, o.I3, o.I4, o.I5} {
			if strings.TrimSpace(sig) != "" {
				fmt.Fprintf(&b, "I%d = %s\n", i+1, sig)
			}
		}
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", a.PeerPublicKey)
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	endpoint := a.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// NormalizeEndpoint проверяет «адрес:порт» и возвращает каноническую
// форму; пустая строка — некорректный ввод.
func NormalizeEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || strings.TrimSpace(host) == "" {
		return ""
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return ""
	}
	return net.JoinHostPort(strings.TrimSpace(host), port)
}

// AccountObfs — активные параметры обфускации: попадают в .conf
// клиентов и в создаваемые туннели WARP (junk и сигнатура I1–I5;
// S/H — штатные, как требует Cloudflare).
type AccountObfs struct {
	Jc      int    `json:"jc"`
	Jmin    int    `json:"jmin"`
	Jmax    int    `json:"jmax"`
	Profile string `json:"profile,omitempty"`
	Domain  string `json:"domain,omitempty"`
	I1      string `json:"i1,omitempty"`
	I2      string `json:"i2,omitempty"`
	I3      string `json:"i3,omitempty"`
	I4      string `json:"i4,omitempty"`
	I5      string `json:"i5,omitempty"`
}

// obfsFrom — параметры обфускации из сгенерированной сигнатуры.
func obfsFrom(res signature.Result, jc, jmin, jmax int) *AccountObfs {
	return &AccountObfs{
		Jc: jc, Jmin: jmin, Jmax: jmax,
		Profile: res.Profile, Domain: res.Domain,
		I1: res.Packets.I1, I2: res.Packets.I2, I3: res.Packets.I3,
		I4: res.Packets.I4, I5: res.Packets.I5,
	}
}

// DefaultObfs — параметры по умолчанию (профиль quic_initial):
// без них конфиг клиента уходит без обфускации.
func DefaultObfs() *AccountObfs {
	res, err := signature.Generate("quic_initial")
	if err != nil {
		return &AccountObfs{Jc: 4, Jmin: 40, Jmax: 70, Profile: "quic_initial"}
	}
	return obfsFrom(res, 4, 40, 70)
}

// MakeObfs собирает активные параметры обфускации: junk-пакеты
// берутся как есть, сигнатура I1–I5 генерируется заново для профиля
// и домена (случайные части допустимы — так же поступает ядро
// при каждом рукопожатии).
func MakeObfs(profile string, domain string, jc, jmin, jmax int) (*AccountObfs, error) {
	switch {
	case jc < 1 || jc > 255:
		return nil, errors.New("Jc: 1–255")
	case jmin < 1 || jmin > 1280 || jmax < 1 || jmax > 1280:
		return nil, errors.New("Jmin/Jmax: 1–1280")
	case jmax < jmin:
		return nil, errors.New("Jmax не может быть меньше Jmin")
	}
	prof := strings.TrimSpace(profile)
	if prof == "" {
		prof = "quic_initial"
	}
	if strings.EqualFold(prof, "none") {
		return &AccountObfs{Jc: jc, Jmin: jmin, Jmax: jmax}, nil
	}
	if signature.CanonicalProtocol(prof) == "" {
		return nil, fmt.Errorf("неизвестный профиль сигнатуры: %s", prof)
	}
	res, err := signature.GenerateWithOptions(prof,
		signature.GenerateOptions{Domain: strings.TrimSpace(domain)})
	if err != nil {
		return nil, err
	}
	return obfsFrom(res, jc, jmin, jmax), nil
}

// NormalizeAddress приводит IPv4-адрес туннеля к виду x.x.x.x/32
// (префикс по умолчанию — /32, как у адресов Cloudflare).
func NormalizeAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return "", errors.New("некорректный адрес")
	}
	host := s
	if i := strings.Index(s, "/"); i >= 0 {
		host = s[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return "", errors.New("некорректный IPv4-адрес")
	}
	return ip.To4().String() + "/32", nil
}

// Load читает учётную запись из файла; (nil, nil) — записи нет.
func Load() (*Account, error) {
	data, err := os.ReadFile(FilePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("разбор %s: %w", FilePath, err)
	}
	return &a, nil
}

// Save сохраняет учётную запись атомарно, файл 0600 (в нём приватный ключ).
func Save(a *Account) error {
	if err := os.MkdirAll(filepath.Dir(FilePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := FilePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, FilePath)
}

// Delete удаляет учётную запись; отсутствие файла — не ошибка.
func Delete() error {
	err := os.Remove(FilePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
