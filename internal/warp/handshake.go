package warp

// Рукопожатие WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) —
// инициатор проверки эндпоинтов WARP. Перенос c-core/warpscout/src/wg.c
// на golang.org/x/crypto; эталон — c-core/warpscout/tools/wgcheck
// (Go-референс ответчика на x/crypto).

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	wgConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMac1    = "mac1----"
	wgMsgInit      = 1
	wgMsgResp      = 2
	wgInitLen      = 148
	wgRespLen      = 92
)

// h256 — BLAKE2s-256 по последовательности частей.
func h256(parts ...[]byte) []byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// wgKDF — ключевой KDF протокола (HMAC-BLAKE2s), как в эталоне wgcheck:
// t0 = HMAC(key, input), t1 = HMAC(t0, 0x01), t_i = HMAC(t0, t_{i-1}‖i).
func wgKDF(key, input []byte, n int) [][]byte {
	mac := func(k, d []byte) []byte {
		m := hmac.New(func() hash.Hash {
			h, _ := blake2s.New256(nil)
			return h
		}, k)
		m.Write(d)
		return m.Sum(nil)
	}
	t0 := mac(key, input)
	out := make([][]byte, 0, n)
	prev := mac(t0, []byte{1})
	out = append(out, prev)
	for i := 2; i <= n; i++ {
		buf := make([]byte, 0, 33)
		buf = append(buf, prev...)
		buf = append(buf, byte(i))
		prev = mac(t0, buf)
		out = append(out, prev)
	}
	return out
}

// aeadSeal — ChaCha20-Poly1305, nonce из 64-битного счётчика (как в WireGuard).
func aeadSeal(key []byte, ctr uint64, pt, ad []byte) []byte {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil
	}
	return a.Seal(nil, wgNonce(ctr), pt, ad)
}

// aeadOpen — расшифровка с проверкой тега; ошибка — тег неверен.
func aeadOpen(key []byte, ctr uint64, ct, ad []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, wgNonce(ctr), ct, ad)
}

func wgNonce(ctr uint64) []byte {
	n := make([]byte, 12)
	binary.LittleEndian.PutUint64(n[4:], ctr)
	return n
}

// hsIdentity — предвычисленные цепочки инициатора для одного пира.
type hsIdentity struct {
	staticPriv *ecdh.PrivateKey
	staticPub  []byte
	peerPub    *ecdh.PublicKey
	ss         []byte // DH(static_priv, peer_pub)
	mac1Key    []byte // HASH("mac1----" ‖ peer_pub)
	c0, h0     []byte
	// reserved — 3 байта client_id учётной записи: Cloudflare
	// идентифицирует по ним устройство (как Xray / sing-box /
	// warp-plus). Пустые байты — сервер не отвечает.
	reserved [3]byte
}

// newHSIdentity собирает идентичность из ключей в base64 (формат
// WireGuard). clientID оставлен в сигнатуре для совместимости, но
// НЕ подставляется в reserved: реальные туннели (ядро amneziawg,
// Keenetic NativeWG) всегда шлют [0, 0, 0], и подстановка даёт
// ложноположительные узлы, которые не работают в туннеле.
func newHSIdentity(privB64, peerB64, clientID string) (*hsIdentity, error) {
	privRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(privRaw) != 32 {
		return nil, errors.New("некорректный приватный ключ")
	}
	peerRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(peerB64))
	if err != nil || len(peerRaw) != 32 {
		return nil, errors.New("некорректный ключ пира")
	}
	staticPriv, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		return nil, err
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerRaw)
	if err != nil {
		return nil, err
	}
	ss, err := staticPriv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	id := &hsIdentity{
		staticPriv: staticPriv,
		staticPub:  staticPriv.PublicKey().Bytes(),
		peerPub:    peerPub,
		ss:         ss,
		mac1Key:    h256([]byte(wgLabelMac1), peerRaw),
	}
	id.c0 = h256([]byte(wgConstruction))
	id.h0 = h256(id.c0, []byte(wgIdentifier))
	id.h0 = h256(id.h0, peerRaw)
	// reserved — нули, как у настоящего туннеля; clientID не используем.
	_ = clientID
	return id, nil
}

// hsSession — состояние рукопожатия с одним эндпоинтом; после
// consumeResponse содержит ключи транспорта для внутренних пакетов.
type hsSession struct {
	id       *hsIdentity
	ePriv    *ecdh.PrivateKey
	ePub     []byte
	c, h     []byte
	localIdx uint32

	// Транспорт (заполняется после успешного ответа).
	established bool
	remoteIdx   uint32
	sendKey     []byte
	recvKey     []byte
	sendCtr     uint64
}

// createInitiation собирает 148-байтовое сообщение initiation
// (зарезервированные байты и mac2 — нули).
func (id *hsIdentity) createInitiation(localIdx uint32) (*hsSession, []byte, error) {
	ePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ePub := ePriv.PublicKey().Bytes()
	s := &hsSession{id: id, ePriv: ePriv, ePub: ePub, c: id.c0, h: id.h0, localIdx: localIdx}
	msg := make([]byte, wgInitLen)
	msg[0] = wgMsgInit
	binary.LittleEndian.PutUint32(msg[4:], localIdx)
	copy(msg[8:], ePub)

	// e
	k := wgKDF(s.c, ePub, 1)
	s.c = k[0]
	s.h = h256(s.h, ePub)
	// es
	dh, err := ePriv.ECDH(id.peerPub)
	if err != nil {
		return nil, nil, err
	}
	k = wgKDF(s.c, dh, 2)
	s.c = k[0]
	// s
	ct := aeadSeal(k[1], 0, id.staticPub, s.h)
	copy(msg[40:], ct)
	s.h = h256(s.h, msg[40:88])
	// ss
	k = wgKDF(s.c, id.ss, 2)
	s.c = k[0]
	// timestamp (TAI64N)
	ct = aeadSeal(k[1], 0, tai64nNow(), s.h)
	copy(msg[88:], ct)
	s.h = h256(s.h, msg[88:116])
	// mac1 считается по нулевым reserved, затем байты подставляются —
	// как в c-core/warpscout («reserved bytes are written after mac1,
	// same as Xray / sing-box / warp-plus»).
	mac, _ := blake2s.New128(id.mac1Key)
	mac.Write(msg[:116])
	copy(msg[116:], mac.Sum(nil))
	copy(msg[1:4], id.reserved[:])
	return s, msg, nil
}

// consumeResponse проверяет 92-байтовый ответ инициатора и выводит
// ключи транспорта. Неверный ответ — ошибка.
func (s *hsSession) consumeResponse(msg []byte) error {
	if len(msg) != wgRespLen || msg[0] != wgMsgResp {
		return errors.New("некорректный ответ рукопожатия")
	}
	if binary.LittleEndian.Uint32(msg[8:]) != s.localIdx {
		return errors.New("ответ для другого сеанса")
	}
	er := msg[12:44]
	peerEph, err := ecdh.X25519().NewPublicKey(er)
	if err != nil {
		return errors.New("некорректный эфемерный ключ")
	}
	c, h := s.c, s.h
	// e
	k := wgKDF(c, er, 1)
	c = k[0]
	h = h256(h, er)
	// ee
	dh, err := s.ePriv.ECDH(peerEph)
	if err != nil {
		return errors.New("ee: общий ключ не выведен")
	}
	k = wgKDF(c, dh, 1)
	c = k[0]
	// se
	dh, err = s.id.staticPriv.ECDH(peerEph)
	if err != nil {
		return errors.New("se: общий ключ не выведен")
	}
	k = wgKDF(c, dh, 1)
	c = k[0]
	// psk (нулевой)
	k = wgKDF(c, make([]byte, 32), 3)
	c, h, key := k[0], h256(h, k[1]), k[2]
	// проверка тега (пустое сообщение)
	if _, err := aeadOpen(key, 0, msg[44:60], h); err != nil {
		return errors.New("тег ответа неверен")
	}
	h = h256(h, msg[44:60])
	// ключи транспорта: первый — наш на отправку, второй — на приём.
	k = wgKDF(c, nil, 2)
	s.c, s.h = c, h
	s.sendKey, s.recvKey = k[0], k[1]
	s.remoteIdx = binary.LittleEndian.Uint32(msg[4:8])
	s.established = true
	return nil
}

// sealTransport шифрует внутренний пакет в сообщение транспорта
// WireGuard (тип 4): индекс пира, счётчик, AEAD. Резервные байты —
// client_id учётной записи (как send_inner в c-core/warpscout).
func (s *hsSession) sealTransport(plain []byte) []byte {
	pad := (16 - len(plain)%16) % 16
	padded := append(append([]byte{}, plain...), make([]byte, pad)...)
	ct := aeadSeal(s.sendKey, s.sendCtr, padded, nil)
	out := make([]byte, 16+len(ct))
	out[0] = 4
	copy(out[1:4], s.id.reserved[:])
	binary.LittleEndian.PutUint32(out[4:], s.remoteIdx)
	binary.LittleEndian.PutUint64(out[8:], s.sendCtr)
	copy(out[16:], ct)
	s.sendCtr++
	return out
}

// openTransport расшифровывает сообщение транспорта (тип 4) во
// внутренний IP-пакет.
func (s *hsSession) openTransport(msg []byte) ([]byte, error) {
	if len(msg) < 32 || msg[0] != 4 {
		return nil, errors.New("не сообщение транспорта")
	}
	ctr := binary.LittleEndian.Uint64(msg[8:16])
	plain, err := aeadOpen(s.recvKey, ctr, msg[16:], nil)
	if err != nil || plain == nil {
		return nil, errors.New("транспорт: тег неверен")
	}
	return plain, nil
}

// tai64nNow — метка времени TAI64N (12 байт) для initiation.
func tai64nNow() []byte {
	now := time.Now()
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, uint64(now.Unix())+0x4000000000000000+10)
	binary.BigEndian.PutUint32(b[8:], uint32(now.Nanosecond()))
	return b
}

// randUint32 — случайный индекс сеанса.
func randUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	return binary.LittleEndian.Uint32(b[:])
}
