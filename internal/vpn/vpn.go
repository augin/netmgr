// Package vpn: управление туннелями WireGuard и AmneziaWG (AWG).
// Конфигурации хранятся в нативном формате wg-quick и совместимы
// с системными утилитами wg / awg.
package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Типы туннелей.
const (
	KindWireGuard = "wireguard"
	KindAWG       = "awg"
)

// Каталоги конфигураций. Переменные — чтобы тесты могли работать во
// временных каталогах; в эксплуатации не меняются.
var (
	DirWireGuard = "/etc/wireguard"
	DirAWG       = "/etc/amnezia/amneziawg"
)

// KV — нераспознанная строка конфигурации (сохраняется как есть).
type KV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Peer — секция [Peer].
type Peer struct {
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
	AllowedIPs   string `json:"allowed_ips"`
	Endpoint     string `json:"endpoint"`
	Keepalive    int    `json:"keepalive"`
	Extra        []KV   `json:"extra"`
}

// AmneziaParams — параметры обфускации AmneziaWG (версии 1.0–3.1).
type AmneziaParams struct {
	Jc   int    `json:"jc"`
	Jmin int    `json:"jmin"`
	Jmax int    `json:"jmax"`
	S1   int    `json:"s1"`
	S2   int    `json:"s2"`
	S3   int    `json:"s3,omitempty"` // AWG 3.0
	S4   int    `json:"s4,omitempty"` // AWG 3.0
	H1   uint32 `json:"h1"`
	H2   uint32 `json:"h2"`
	H3   uint32 `json:"h3"`
	H4   uint32 `json:"h4"`
	// H1–H4 диапазонами «min-max» (AWG 2.0); если заданы — заменяют
	// числовые H1–H4 в конфиге.
	H1Range string `json:"h1_range,omitempty"`
	H2Range string `json:"h2_range,omitempty"`
	H3Range string `json:"h3_range,omitempty"`
	H4Range string `json:"h4_range,omitempty"`
	// Маскировочные пакеты I1–I5 (CPS-строки, AWG 1.5+).
	I1 string `json:"i1,omitempty"`
	I2 string `json:"i2,omitempty"`
	I3 string `json:"i3,omitempty"`
	I4 string `json:"i4,omitempty"`
	I5 string `json:"i5,omitempty"`
	// AmneziaWG 3.0: защита заголовков, паддинг и таймеры (число или
	// диапазон min-max).
	HeaderProtectionKey    string `json:"header_protection_key,omitempty"`
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         string `json:"rekey_after_time,omitempty"`
	RekeyTimeout           string `json:"rekey_timeout,omitempty"`
	RejectAfterTime        string `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   string `json:"max_handshake_attempts,omitempty"`
	// AmneziaWG 3.1: флаги устройства.
	RandomTrailers bool `json:"random_trailers,omitempty"`
	DisableCookies bool `json:"disable_cookies,omitempty"`
}

// ConfLines — строки [Interface] с параметрами обфускации в порядке
// записи (общие для серверного конфига и .conf клиента).
func (a *AmneziaParams) ConfLines() []KV {
	if a == nil {
		return nil
	}
	out := []KV{
		{"Jc", strconv.Itoa(a.Jc)},
		{"Jmin", strconv.Itoa(a.Jmin)},
		{"Jmax", strconv.Itoa(a.Jmax)},
		{"S1", strconv.Itoa(a.S1)},
		{"S2", strconv.Itoa(a.S2)},
	}
	if a.S3 > 0 {
		out = append(out, KV{"S3", strconv.Itoa(a.S3)})
	}
	if a.S4 > 0 {
		out = append(out, KV{"S4", strconv.Itoa(a.S4)})
	}
	hs := []struct {
		n uint32
		r string
	}{{a.H1, a.H1Range}, {a.H2, a.H2Range}, {a.H3, a.H3Range}, {a.H4, a.H4Range}}
	for i, h := range hs {
		key := "H" + strconv.Itoa(i+1)
		if strings.TrimSpace(h.r) != "" {
			out = append(out, KV{key, strings.TrimSpace(h.r)})
		} else {
			out = append(out, KV{key, strconv.FormatUint(uint64(h.n), 10)})
		}
	}
	if a.HeaderProtectionKey != "" {
		out = append(out, KV{"HeaderProtectionKey", a.HeaderProtectionKey})
	}
	for _, kv := range []KV{
		{"ContentPaddingAddition", a.ContentPaddingAddition},
		{"RekeyAfterTime", a.RekeyAfterTime},
		{"RekeyTimeout", a.RekeyTimeout},
		{"RejectAfterTime", a.RejectAfterTime},
		{"KeepaliveTimeout", a.KeepaliveTimeout},
		{"MaxHandshakeAttempts", a.MaxHandshakeAttempts},
	} {
		if kv.Value != "" {
			out = append(out, kv)
		}
	}
	for i, sig := range []string{a.I1, a.I2, a.I3, a.I4, a.I5} {
		if s := strings.TrimSpace(sig); s != "" {
			out = append(out, KV{"I" + strconv.Itoa(i+1), s})
		}
	}
	if a.RandomTrailers {
		out = append(out, KV{"RandomTrailers", "on"})
	}
	if a.DisableCookies {
		out = append(out, KV{"DisableCookies", "on"})
	}
	return out
}

// Tunnel — туннель WireGuard/AWG (секции [Interface] и [Peer]).
type Tunnel struct {
	ID         string         `json:"id"`   // имя интерфейса, оно же имя файла
	Name       string         `json:"name"` // описание
	Address    string         `json:"address"`
	PrivateKey string         `json:"private_key"`
	PublicKey  string         `json:"public_key"` // вычисляется, в файле не хранится
	ListenPort int            `json:"listen_port"`
	DNS        string         `json:"dns"`
	MTU        int            `json:"mtu"`
	Table      string         `json:"table"` // маршрутизация: авто | off | main | номер
	Amnezia    *AmneziaParams `json:"amnezia,omitempty"`
	Peers      []Peer         `json:"peers"`
	Extra      []KV           `json:"extra"`
}

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// Dir возвращает каталог конфигураций по типу туннеля.
func Dir(kind string) string {
	if kind == KindAWG {
		return DirAWG
	}
	return DirWireGuard
}

// Binaries возвращает имена утилит для типа туннеля.
func Binaries(kind string) (quick, tool string) {
	if kind == KindAWG {
		return "awg-quick", "awg"
	}
	return "wg-quick", "wg"
}

// List читает все туннели указанного типа.
func List(kind string) ([]Tunnel, error) {
	dir := Dir(kind)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("чтение %s: %w", dir, err)
	}
	var out []Tunnel
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".conf")
		t, err := Read(kind, id)
		if err != nil {
			// Нечитаемый файл показываем как есть, без тела.
			out = append(out, Tunnel{ID: id, Name: "ошибка чтения конфигурации"})
			continue
		}
		out = append(out, *t)
	}
	return out, nil
}

// Entry — туннель вместе с его типом.
type Entry struct {
	Kind   string
	Tunnel Tunnel
}

// ListAll читает туннели всех типов. Каталог, который нельзя прочитать,
// пропускается: отсутствие WireGuard или AmneziaWG не ошибка.
func ListAll() []Entry {
	var out []Entry
	for _, kind := range []string{KindWireGuard, KindAWG} {
		tunnels, err := List(kind)
		if err != nil {
			continue
		}
		for _, t := range tunnels {
			out = append(out, Entry{Kind: kind, Tunnel: t})
		}
	}
	return out
}

// Read читает конфигурацию туннеля.
func Read(kind, id string) (*Tunnel, error) {
	if !ifaceRe.MatchString(id) {
		return nil, fmt.Errorf("недопустимое имя интерфейса %q", id)
	}
	data, err := os.ReadFile(filepath.Join(Dir(kind), id+".conf"))
	if err != nil {
		return nil, fmt.Errorf("чтение конфигурации %s: %w", id, err)
	}
	t, err := Parse(string(data))
	if err != nil {
		return nil, err
	}
	t.ID = id
	if t.PublicKey == "" && t.PrivateKey != "" {
		t.PublicKey, _ = PublicFromPrivate(t.PrivateKey)
	}
	return t, nil
}

// Parse разбирает конфигурацию в формате wg-quick.
func Parse(text string) (*Tunnel, error) {
	t := &Tunnel{}
	section := "" // "" | "interface" | "peer"
	var peer *Peer

	flushPeer := func() {
		if peer != nil {
			t.Peers = append(t.Peers, *peer)
			peer = nil
		}
	}

	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			if section == "" {
				if name, ok := parseNameComment(line); ok {
					t.Name = name
				}
			}
			continue
		case strings.EqualFold(line, "[Interface]"):
			flushPeer()
			section = "interface"
			continue
		case strings.EqualFold(line, "[Peer]"):
			flushPeer()
			section = "peer"
			peer = &Peer{}
			continue
		}

		key, value := splitKV(line)
		if key == "" {
			continue
		}
		if section == "peer" {
			parsePeerField(peer, key, value)
			continue
		}
		parseInterfaceField(t, key, value)
	}
	flushPeer()
	return t, nil
}

func parseNameComment(line string) (string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
	for _, prefix := range []string{"Описание:", "Name:", "name:"} {
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)), true
		}
	}
	return "", false
}

func splitKV(line string) (key, value string) {
	idx := strings.IndexAny(line, "=\t")
	if idx < 0 {
		return "", ""
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
}

func parseInterfaceField(t *Tunnel, key, value string) {
	switch strings.ToLower(key) {
	case "address":
		t.Address = value
	case "privatekey":
		t.PrivateKey = value
	case "listenport":
		t.ListenPort, _ = strconv.Atoi(value)
	case "dns":
		t.DNS = value
	case "mtu":
		t.MTU, _ = strconv.Atoi(value)
	case "table":
		t.Table = value
	case "jc":
		t.ensureAmnezia().Jc, _ = strconv.Atoi(value)
	case "jmin":
		t.ensureAmnezia().Jmin, _ = strconv.Atoi(value)
	case "jmax":
		t.ensureAmnezia().Jmax, _ = strconv.Atoi(value)
	case "s1":
		t.ensureAmnezia().S1, _ = strconv.Atoi(value)
	case "s2":
		t.ensureAmnezia().S2, _ = strconv.Atoi(value)
	case "s3":
		t.ensureAmnezia().S3, _ = strconv.Atoi(value)
	case "s4":
		t.ensureAmnezia().S4, _ = strconv.Atoi(value)
	case "h1":
		if strings.Contains(value, "-") {
			t.ensureAmnezia().H1Range = value
		} else {
			t.ensureAmnezia().H1 = parseUint32(value)
		}
	case "h2":
		if strings.Contains(value, "-") {
			t.ensureAmnezia().H2Range = value
		} else {
			t.ensureAmnezia().H2 = parseUint32(value)
		}
	case "h3":
		if strings.Contains(value, "-") {
			t.ensureAmnezia().H3Range = value
		} else {
			t.ensureAmnezia().H3 = parseUint32(value)
		}
	case "h4":
		if strings.Contains(value, "-") {
			t.ensureAmnezia().H4Range = value
		} else {
			t.ensureAmnezia().H4 = parseUint32(value)
		}
	case "i1":
		t.ensureAmnezia().I1 = value
	case "i2":
		t.ensureAmnezia().I2 = value
	case "i3":
		t.ensureAmnezia().I3 = value
	case "i4":
		t.ensureAmnezia().I4 = value
	case "i5":
		t.ensureAmnezia().I5 = value
	case "headerprotectionkey":
		t.ensureAmnezia().HeaderProtectionKey = value
	case "contentpaddingaddition":
		t.ensureAmnezia().ContentPaddingAddition = value
	case "rekeyaftertime":
		t.ensureAmnezia().RekeyAfterTime = value
	case "rekeytimeout":
		t.ensureAmnezia().RekeyTimeout = value
	case "rejectaftertime":
		t.ensureAmnezia().RejectAfterTime = value
	case "keepalivetimeout":
		t.ensureAmnezia().KeepaliveTimeout = value
	case "maxhandshakeattempts":
		t.ensureAmnezia().MaxHandshakeAttempts = value
	case "randomtrailers":
		t.ensureAmnezia().RandomTrailers = parseOnOff(value)
	case "disablecookies":
		t.ensureAmnezia().DisableCookies = parseOnOff(value)
	default:
		t.Extra = append(t.Extra, KV{Key: key, Value: value})
	}
}

func parsePeerField(p *Peer, key, value string) {
	switch strings.ToLower(key) {
	case "publickey":
		p.PublicKey = value
	case "presharedkey":
		p.PresharedKey = value
	case "allowedips":
		p.AllowedIPs = value
	case "endpoint":
		p.Endpoint = value
	case "persistentkeepalive":
		p.Keepalive, _ = strconv.Atoi(value)
	default:
		p.Extra = append(p.Extra, KV{Key: key, Value: value})
	}
}

// parseOnOff разбирает булев флаг AWG («on»/«true»/«yes»/«1»).
func parseOnOff(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "on", "true", "yes", "1":
		return true
	}
	return false
}

func parseUint32(value string) uint32 {
	v, _ := strconv.ParseUint(value, 10, 32)
	return uint32(v)
}

func (t *Tunnel) ensureAmnezia() *AmneziaParams {
	if t.Amnezia == nil {
		t.Amnezia = &AmneziaParams{}
	}
	return t.Amnezia
}

// Render собирает конфигурацию в формате wg-quick.
func (t *Tunnel) Render() []byte {
	var b strings.Builder
	if t.Name != "" {
		fmt.Fprintf(&b, "# Описание: %s\n", t.Name)
	}
	b.WriteString("[Interface]\n")
	writeKV(&b, "Address", t.Address)
	writeKV(&b, "PrivateKey", t.PrivateKey)
	if t.ListenPort > 0 {
		writeKV(&b, "ListenPort", strconv.Itoa(t.ListenPort))
	}
	writeKV(&b, "DNS", t.DNS)
	if t.MTU > 0 {
		writeKV(&b, "MTU", strconv.Itoa(t.MTU))
	}
	writeKV(&b, "Table", t.Table)
	if a := t.Amnezia; a != nil {
		for _, kv := range a.ConfLines() {
			writeKV(&b, kv.Key, kv.Value)
		}
	}
	for _, kv := range t.Extra {
		writeKV(&b, kv.Key, kv.Value)
	}

	for i := range t.Peers {
		p := &t.Peers[i]
		b.WriteString("\n[Peer]\n")
		writeKV(&b, "PublicKey", p.PublicKey)
		writeKV(&b, "PresharedKey", p.PresharedKey)
		writeKV(&b, "AllowedIPs", p.AllowedIPs)
		writeKV(&b, "Endpoint", p.Endpoint)
		if p.Keepalive > 0 {
			writeKV(&b, "PersistentKeepalive", strconv.Itoa(p.Keepalive))
		}
		for _, kv := range p.Extra {
			writeKV(&b, kv.Key, kv.Value)
		}
	}
	return []byte(b.String())
}

func writeKV(b *strings.Builder, key, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(b, "%s = %s\n", key, value)
}

// Save проверяет и записывает конфигурацию туннеля.
func (t *Tunnel) Save(kind string) error {
	if err := t.Validate(kind); err != nil {
		return err
	}
	if t.PublicKey == "" && t.PrivateKey != "" {
		t.PublicKey, _ = PublicFromPrivate(t.PrivateKey)
	}
	dir := Dir(kind)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("создание %s: %w", dir, err)
	}
	path := filepath.Join(dir, t.ID+".conf")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, t.Render(), 0600); err != nil {
		return fmt.Errorf("запись %s: %w", path, err)
	}
	return os.Rename(tmp, path)
}

// Delete удаляет конфигурацию туннеля.
func Delete(kind, id string) error {
	if !ifaceRe.MatchString(id) {
		return fmt.Errorf("недопустимое имя интерфейса %q", id)
	}
	path := filepath.Join(Dir(kind), id+".conf")
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("туннель %s не найден", id)
	}
	return os.Remove(path)
}

// Validate проверяет конфигурацию туннеля.
func (t *Tunnel) Validate(kind string) error {
	if !ifaceRe.MatchString(t.ID) {
		return fmt.Errorf("недопустимое имя интерфейса %q", t.ID)
	}
	if strings.ContainsAny(t.Name, "\n\r") {
		return fmt.Errorf("описание содержит перевод строки")
	}
	if t.Address == "" {
		return fmt.Errorf("укажите адрес интерфейса")
	}
	for _, addr := range strings.Split(t.Address, ",") {
		addr = strings.TrimSpace(addr)
		if _, _, err := parseCIDR(addr); err != nil {
			return fmt.Errorf("адрес %q должен быть в формате IP/префикс", addr)
		}
	}
	if t.PrivateKey != "" {
		if err := validateKey(t.PrivateKey); err != nil {
			return fmt.Errorf("приватный ключ: %w", err)
		}
	}
	if t.ListenPort < 0 || t.ListenPort > 65535 {
		return fmt.Errorf("порт должен быть в диапазоне 0–65535")
	}
	if t.MTU != 0 && (t.MTU < 1280 || t.MTU > 9000) {
		return fmt.Errorf("MTU должен быть в диапазоне 1280–9000")
	}
	switch t.Table {
	case "", "auto", "off", "main":
	default:
		if n, err := strconv.Atoi(t.Table); err != nil || n < 0 || n > 0xffffffff {
			return fmt.Errorf("таблица маршрутов должна быть auto, off, main или номером")
		}
	}
	for _, dns := range strings.Split(t.DNS, ",") {
		dns = strings.TrimSpace(dns)
		if dns == "" {
			continue
		}
		if net.ParseIP(dns) == nil {
			return fmt.Errorf("некорректный DNS-сервер %q", dns)
		}
	}
	if kind == KindAWG && t.Amnezia != nil {
		a := t.Amnezia
		if a.Jmin > a.Jmax {
			return fmt.Errorf("Jmin не может быть больше Jmax")
		}
		if a.Jc < 0 || a.Jc > 255 {
			return fmt.Errorf("Jc должен быть в диапазоне 0–255")
		}
	}
	// Сервер (с ListenPort) может быть без пиров — клиенты добавляются
	// позже; для клиентского туннеля пир обязателен.
	if len(t.Peers) == 0 && t.ListenPort <= 0 {
		return fmt.Errorf("добавьте хотя бы одного пира")
	}
	for i := range t.Peers {
		if err := t.Peers[i].validate(); i >= 0 && err != nil {
			return fmt.Errorf("пир %d: %w", i+1, err)
		}
	}
	return nil
}

func (p *Peer) validate() error {
	if err := validateKey(p.PublicKey); err != nil {
		return fmt.Errorf("публичный ключ: %w", err)
	}
	if p.PresharedKey != "" {
		if err := validateKey(p.PresharedKey); err != nil {
			return fmt.Errorf("preshared key: %w", err)
		}
	}
	if strings.TrimSpace(p.AllowedIPs) == "" {
		return fmt.Errorf("укажите AllowedIPs")
	}
	for _, cidr := range strings.Split(p.AllowedIPs, ",") {
		cidr = strings.TrimSpace(cidr)
		if _, _, err := parseCIDR(cidr); err != nil {
			return fmt.Errorf("AllowedIPs: %q должен быть в формате IP/префикс", cidr)
		}
	}
	if p.Endpoint != "" {
		host, port, err := net.SplitHostPort(p.Endpoint)
		if err != nil || host == "" {
			return fmt.Errorf("некорректный endpoint %q", p.Endpoint)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("некорректный порт в endpoint %q", p.Endpoint)
		}
	}
	if p.Keepalive < 0 || p.Keepalive > 65535 {
		return fmt.Errorf("keepalive должен быть в диапазоне 0–65535")
	}
	return nil
}

// --- ключи ---

// GenerateKeypair создаёт пару ключей X25519 (как в wg genkey).
func GenerateKeypair() (private, public string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("генерация ключа: %w", err)
	}
	private = base64.StdEncoding.EncodeToString(key.Bytes())
	public = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	return private, public, nil
}

// PublicFromPrivate вычисляет публичный ключ по приватному.
func PublicFromPrivate(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil {
		return "", fmt.Errorf("ключ должен быть в base64")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("некорректный приватный ключ: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// GeneratePresharedKey создаёт общий ключ (preshared key).
func GeneratePresharedKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func validateKey(value string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return fmt.Errorf("ключ должен быть в base64")
	}
	if len(raw) != 32 {
		return fmt.Errorf("ключ должен быть длиной 32 байта")
	}
	return nil
}

// --- вспомогательные ---

func parseCIDR(value string) (string, int, error) {
	ip, ipnet, err := net.ParseCIDR(value)
	if err != nil {
		return "", 0, err
	}
	ones, _ := ipnet.Mask.Size()
	return ip.String(), ones, nil
}
