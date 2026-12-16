package signature

// Ключи QUIC Initial и HKDF — нужны генератору quic_initial для
// настоящего ClientHello внутри пакета. Перенос из hoaxisr/awg-manager,
// internal/signature/capture.go (MIT).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// quicV1InitialSalt — соль Initial QUIC v1 (RFC 9001 §5.2).
var quicV1InitialSalt, _ = hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

// deriveInitialKeys выводит ключи Initial из DCID.
func deriveInitialKeys(dcid []byte) (key, iv, hp []byte, err error) {
	initialSecret := hkdfExtract(quicV1InitialSalt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	key = hkdfExpandLabel(clientSecret, "quic key", nil, 16)
	iv = hkdfExpandLabel(clientSecret, "quic iv", nil, 12)
	hp = hkdfExpandLabel(clientSecret, "quic hp", nil, 16)
	return key, iv, hp, nil
}

// hkdfExtract — HKDF-Extract (RFC 5869) на HMAC-SHA256.
func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpandLabel — HKDF-Expand-Label из TLS 1.3 (RFC 8446 §7.1);
// к метке автоматически добавляется префикс "tls13 ".
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	var hkdfLabel []byte
	hkdfLabel = append(hkdfLabel, byte(length>>8), byte(length))
	hkdfLabel = append(hkdfLabel, byte(len(fullLabel)))
	hkdfLabel = append(hkdfLabel, []byte(fullLabel)...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)
	return hkdfExpand(secret, hkdfLabel, length)
}

// hkdfExpand — HKDF-Expand (RFC 5869) на HMAC-SHA256.
func hkdfExpand(prk, info []byte, length int) []byte {
	hashLen := sha256.Size
	n := (length + hashLen - 1) / hashLen
	var out []byte
	var prev []byte
	for i := 1; i <= n; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}
