package warp

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"testing"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// Векторы из c-core/warpscout/src/selftest_vectors.h — сгенерированы
// эталоном tools/wgcheck на golang.org/x/crypto (RFC 7693 / 8439 / 7748).

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vecBytes(n int, step byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) * step
	}
	return b
}

func TestBlake2sVectors(t *testing.T) {
	key := vecBytes(32, 1)
	buf := vecBytes(64, 1)
	big := vecBytes(1000, 7)

	keyed := func(k, in []byte) []byte {
		h, _ := blake2s.New256(k)
		h.Write(in)
		return h.Sum(nil)
	}
	mac128 := func(k, in []byte) []byte {
		h, _ := blake2s.New128(k)
		h.Write(in)
		return h.Sum(nil)
	}
	hmacB2s := func(k, in []byte) []byte {
		m := hmac.New(func() hash.Hash {
			h, _ := blake2s.New256(nil)
			return h
		}, k)
		m.Write(in)
		return m.Sum(nil)
	}

	cases := map[string][]byte{
		"508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982": h256([]byte("abc")),
		"48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49": keyed(key, nil),
		"8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4": keyed(key, buf),
		"864cc6649876b99e9f3f8519efaeb794ad1808c9af52b996583fb5a54c74a46d": h256(big),
		"52ce332b6f66b57c834579db50e08ba1":                                 mac128(key, big[:116]),
		"856f1b248b4d5a741767b3242d3d7a3474e4c3ff1681af8bdd10d7fb6b428d1f": hmacB2s(key, []byte("wireguard")),
	}
	for want, got := range cases {
		if hex.EncodeToString(got) != want {
			t.Errorf("BLAKE2s: получено %x, ожидалось %s", got, want)
		}
	}
}

func TestWGKDFVectors(t *testing.T) {
	key := vecBytes(32, 1)
	buf := vecBytes(64, 1)
	out := wgKDF(key, buf[:32], 3)
	want := []string{
		"1fcf29000a27f12dc0691acf0f15bf4c55199f925d65441a3c08b566fce08d13",
		"704818f0cdc896cc3d7fe77c61f24e33db30aa69ef63758d5cfce8d6335c1b46",
		"7c46c5eddb1418694b9a599d7d5842039b4fbbf946e376bf59d19847342fee80",
	}
	for i, w := range want {
		if hex.EncodeToString(out[i]) != w {
			t.Errorf("KDF t%d: получено %x, ожидалось %s", i+1, out[i], w)
		}
	}
}

func TestAEADVectors(t *testing.T) {
	// RFC 8439 §2.8.2 (входы из wgcheck).
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "070000004041424344454647")
	ad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := mustHex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag := mustHex(t, "1ae10b594f09e26a7e902ecbd0600691")

	a, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := a.Seal(nil, nonce, pt, ad)
	if string(sealed[:len(pt)]) != string(wantCT) {
		t.Errorf("шифртекст не совпал")
	}
	if !hmac.Equal(sealed[len(pt):], wantTag) {
		t.Errorf("тег: %x, ожидался %s", sealed[len(pt):], wantTag)
	}
	// Наш aeadSeal/aeadOpen: nonce из счётчика WireGuard (wgNonce
	// зануляет старшие 4 байта — поэтому вектор RFC выше читается
	// напрямую через x/crypto).
	sealedWG := aeadSeal(key, 1, pt, ad)
	plain, err := aeadOpen(key, 1, sealedWG, ad)
	if err != nil || string(plain) != string(pt) {
		t.Errorf("расшифровка: %v", err)
	}
	// Пустое сообщение с nonce-счётчиком (VEC_AEAD_WG_EMPTY).
	empty := aeadSeal(key, 0x0102030405060708, nil, ad)
	if hex.EncodeToString(empty) != "0415261ecdc58836e06f6326aa343fb6" {
		t.Errorf("пустое AEAD: %x", empty)
	}
	// Подделанный тег отвергается.
	bad := append([]byte{}, sealedWG...)
	bad[0] ^= 1
	if _, err := aeadOpen(key, 1, bad, ad); err == nil {
		t.Errorf("подделанный тег принят")
	}
}

func TestX25519Vectors(t *testing.T) {
	// RFC 7748 (входы из wgcheck).
	aPriv := mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bPriv := mustHex(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	wantAPub := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	wantBPub := mustHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	wantShared := mustHex(t, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	aKey, err := ecdh.X25519().NewPrivateKey(aPriv)
	if err != nil {
		t.Fatal(err)
	}
	bKey, err := ecdh.X25519().NewPrivateKey(bPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(aKey.PublicKey().Bytes(), wantAPub) {
		t.Errorf("публичный ключ A: %x", aKey.PublicKey().Bytes())
	}
	if !hmac.Equal(bKey.PublicKey().Bytes(), wantBPub) {
		t.Errorf("публичный ключ B: %x", bKey.PublicKey().Bytes())
	}
	shared, err := aKey.ECDH(bKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(shared, wantShared) {
		t.Errorf("общий ключ: %x", shared)
	}
}

// fakeRespond — ответчик рукопожатия (порт tools/wgcheck responder):
// принимает initiation и собирает валидный ответ. В тестах заменяет
// настоящий сервер WARP.
func fakeHandshake(serverPriv *ecdh.PrivateKey, pkt []byte) ([]byte, []byte, []byte, error) {
	if len(pkt) != wgInitLen || pkt[0] != wgMsgInit {
		return nil, nil, nil, errors.New("не initiation")
	}
	pub := serverPriv.PublicKey().Bytes()
	// mac1 — как у инициатора, но ключ выводится из публичного ключа сервера.
	mac1Key := h256([]byte(wgLabelMac1), pub)
	mac, _ := blake2s.New128(mac1Key)
	mac.Write(pkt[:116])
	if !hmac.Equal(mac.Sum(nil), pkt[116:132]) {
		return nil, nil, nil, errors.New("mac1 не совпал")
	}
	c := h256([]byte(wgConstruction))
	h := h256(c, []byte(wgIdentifier))
	h = h256(h, pub)
	eI, err := ecdh.X25519().NewPublicKey(pkt[8:40])
	if err != nil {
		return nil, nil, nil, err
	}
	k := wgKDF(c, pkt[8:40], 1)
	c = k[0]
	h = h256(h, pkt[8:40])
	// es
	dh, err := serverPriv.ECDH(eI)
	if err != nil {
		return nil, nil, nil, err
	}
	k = wgKDF(c, dh, 2)
	c = k[0]
	sI, err := aeadOpen(k[1], 0, pkt[40:88], h)
	if err != nil {
		return nil, nil, nil, errors.New("статический ключ не расшифровался")
	}
	h = h256(h, pkt[40:88])
	// ss
	dh, err = serverPriv.ECDH(mustPeer(sI))
	if err != nil {
		return nil, nil, nil, err
	}
	k = wgKDF(c, dh, 2)
	c = k[0]
	if _, err := aeadOpen(k[1], 0, pkt[88:116], h); err != nil {
		return nil, nil, nil, errors.New("метка времени не расшифровалась")
	}
	h = h256(h, pkt[88:116])

	// Ответ.
	eRpriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	eR := eRpriv.PublicKey().Bytes()
	resp := make([]byte, wgRespLen)
	resp[0] = wgMsgResp
	binary.LittleEndian.PutUint32(resp[4:], randUint32())
	binary.LittleEndian.PutUint32(resp[8:], binary.LittleEndian.Uint32(pkt[4:8]))
	copy(resp[12:44], eR)
	k = wgKDF(c, eR, 1)
	c = k[0]
	h = h256(h, eR)
	dh, err = eRpriv.ECDH(eI) // ee
	if err != nil {
		return nil, nil, nil, err
	}
	k = wgKDF(c, dh, 1)
	c = k[0]
	dh, err = eRpriv.ECDH(mustPeer(sI)) // se
	if err != nil {
		return nil, nil, nil, err
	}
	k = wgKDF(c, dh, 1)
	c = k[0]
	k = wgKDF(c, make([]byte, 32), 3) // psk — нули
	c = k[0]
	h = h256(h, k[1])
	copy(resp[44:60], aeadSeal(k[2], 0, nil, h))
	// Ключи транспорта: сервер шлёт tk[1], принимает tk[0].
	tk := wgKDF(c, nil, 2)
	return resp, tk[1], tk[0], nil
}

// fakeRespond — совместимость для тестов рукопожатия: только ответ.
func fakeRespond(serverPriv *ecdh.PrivateKey, pkt []byte) ([]byte, error) {
	resp, _, _, err := fakeHandshake(serverPriv, pkt)
	return resp, err
}

func mustPeer(raw []byte) *ecdh.PublicKey {
	p, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		panic(err)
	}
	return p
}

func keypair(t *testing.T) (privB64 string, priv *ecdh.PrivateKey) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), k
}

// TestHandshakeLoopback — полный обмен: инициатор против эталонного
// ответчика, офлайн (без сети).
func TestHandshakeLoopback(t *testing.T) {
	clientPriv, _ := keypair(t)
	_, serverKey := keypair(t)
	id, err := newHSIdentity(clientPriv, base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), "")
	if err != nil {
		t.Fatal(err)
	}
	sess, msg, err := id.createInitiation(0x12345678)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg) != wgInitLen || msg[0] != wgMsgInit {
		t.Fatalf("initiation: длина %d, тип %d", len(msg), msg[0])
	}
	resp, err := fakeRespond(serverKey, msg)
	if err != nil {
		t.Fatalf("ответчик: %v", err)
	}
	if err := sess.consumeResponse(resp); err != nil {
		t.Fatalf("ответ не принят: %v", err)
	}
}

// TestHandshakeRejectsGarbage — мусор и чужие ответы отвергаются.
func TestHandshakeRejectsGarbage(t *testing.T) {
	clientPriv, _ := keypair(t)
	_, serverKey := keypair(t)
	id, err := newHSIdentity(clientPriv, base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), "")
	if err != nil {
		t.Fatal(err)
	}
	sess, _, err := id.createInitiation(7)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.consumeResponse(make([]byte, wgRespLen)); err == nil {
		t.Errorf("нулевой ответ принят")
	}
	if err := sess.consumeResponse(make([]byte, 10)); err == nil {
		t.Errorf("короткий ответ принят")
	}
	// Ответ для другого сеанса.
	_, msg2, _ := id.createInitiation(8)
	resp, err := fakeRespond(serverKey, msg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.consumeResponse(resp); err == nil {
		t.Errorf("ответ для чужого индекса принят")
	}
}
