package vpn

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"netmgr/internal/signature"
)

// AWGObfsLatest — последняя версия параметров обфускации (по умолчанию
// при генерации).
const AWGObfsLatest = "3.1"

// AWGObfsVersions — поддерживаемые версии генерации параметров.
var AWGObfsVersions = []string{"1.0", "1.5", "2.0", "3.0", "3.1"}

// NormalizeObfsVersion приводит версию к канонической; пустая и
// «latest» — последняя.
func NormalizeObfsVersion(v string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(v))
	s = strings.TrimSpace(strings.TrimPrefix(s, "awg"))
	if s == "" || s == "latest" {
		return AWGObfsLatest, nil
	}
	for _, known := range AWGObfsVersions {
		if s == known {
			return s, nil
		}
	}
	return "", fmt.Errorf("неизвестная версия обфускации AWG: %s", v)
}

func rndRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return lo
	}
	return lo + int(n.Int64())
}

// baseAmnezia — общие для всех версий диапазоны (asc-generator.ts из
// awg-manager): Jc 3–8, Jmin 64–128, Jmax 256–512, S1/S2 15–32;
// H1–H4 — разнесённые базы 1e8 / 1.2e9 / 2.4e9 / 3.6e9 с отступом
// до 4 млн.
func baseAmnezia() *AmneziaParams {
	return &AmneziaParams{
		Jc:   rndRange(3, 8),
		Jmin: rndRange(64, 128),
		Jmax: rndRange(256, 512),
		S1:   rndRange(15, 32),
		S2:   rndRange(15, 32),
	}
}

var awgHBases = [4]uint32{100000000, 1200000000, 2400000000, 3600000000}

// randomHeaderKey — 32-байтовый ключ защиты заголовков (base64).
func randomHeaderKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// GenerateAmneziaVersion генерирует параметры обфускации выбранной
// версии (1.0, 1.5, 2.0, 3.0, 3.1):
//
//	1.0 — Jc/Jmin/Jmax/S1/S2 + H1–H4 числами;
//	1.5 — то же + сигнатура I1–I5;
//	2.0 — H1–H4 диапазонами «min-max»;
//	3.0 — S3/S4, HeaderProtectionKey, паддинг и таймеры (H = 1..4);
//	3.1 — то же + RandomTrailers и DisableCookies.
func GenerateAmneziaVersion(version string) (*AmneziaParams, error) {
	v, err := NormalizeObfsVersion(version)
	if err != nil {
		return nil, err
	}
	a := baseAmnezia()
	switch v {
	case "3.0", "3.1":
		// S1–S4 при защите заголовков не меньше 12 (nonce), H шифруются.
		a.S1 = rndRange(15, 32)
		a.S2 = rndRange(15, 32)
		a.S3 = rndRange(12, 24)
		a.S4 = rndRange(12, 18)
		a.H1, a.H2, a.H3, a.H4 = 1, 2, 3, 4
		a.HeaderProtectionKey = randomHeaderKey()
		a.ContentPaddingAddition = "10-100"
		a.RekeyAfterTime = "100-120"
		a.RekeyTimeout = "3-7"
		a.RejectAfterTime = "150-180"
		a.KeepaliveTimeout = "5-15"
		a.MaxHandshakeAttempts = "15-20"
		if v == "3.1" {
			a.RandomTrailers = true
			a.DisableCookies = true
		}
	case "2.0":
		for i, base := range awgHBases {
			start := base + uint32(rndRange(0, 4000000))
			spread := uint32(rndRange(100000, 500000))
			setHRange(a, i, fmt.Sprintf("%d-%d", start, start+spread))
		}
	case "1.5":
		for i, base := range awgHBases {
			setHNum(a, i, base+uint32(rndRange(0, 4000000)))
		}
		res, err := signature.Generate("quic_initial")
		if err != nil {
			return nil, fmt.Errorf("генерация сигнатуры AWG 1.5: %w", err)
		}
		for i, cps := range []string{res.Packets.I1, res.Packets.I2, res.Packets.I3, res.Packets.I4, res.Packets.I5} {
			setI(a, i, cps)
		}
	default: // 1.0
		for i, base := range awgHBases {
			setHNum(a, i, base+uint32(rndRange(0, 4000000)))
		}
	}
	return a, nil
}

func setHRange(a *AmneziaParams, i int, v string) {
	switch i {
	case 0:
		a.H1Range = v
	case 1:
		a.H2Range = v
	case 2:
		a.H3Range = v
	case 3:
		a.H4Range = v
	}
}

func setHNum(a *AmneziaParams, i int, v uint32) {
	switch i {
	case 0:
		a.H1 = v
	case 1:
		a.H2 = v
	case 2:
		a.H3 = v
	case 3:
		a.H4 = v
	}
}

func setI(a *AmneziaParams, i int, v string) {
	switch i {
	case 0:
		a.I1 = v
	case 1:
		a.I2 = v
	case 2:
		a.I3 = v
	case 3:
		a.I4 = v
	case 4:
		a.I5 = v
	}
}

// GenerateAmnezia возвращает параметры последней версии (3.1).
func GenerateAmnezia() *AmneziaParams {
	a, err := GenerateAmneziaVersion(AWGObfsLatest)
	if err != nil {
		return &AmneziaParams{Jc: 4, Jmin: 64, Jmax: 256, S1: 20, S2: 20}
	}
	return a
}

var (
	obfsRangeRe = regexp.MustCompile(`^\d+-\d+$`)
	obfsNumRe   = regexp.MustCompile(`^\d+$`)
)

// ValidateAmnezia проверяет параметры обфускации перед сохранением.
func ValidateAmnezia(a *AmneziaParams) string {
	if a == nil {
		return ""
	}
	switch {
	case a.Jc < 0 || a.Jc > 255:
		return "Jc: 0–255"
	case a.Jmin < 0 || a.Jmax < 0:
		return "Jmin и Jmax не могут быть отрицательными"
	case a.Jmin > a.Jmax:
		return "Jmin не может быть больше Jmax"
	case a.S1 < 0 || a.S1 > 1280 || a.S2 < 0 || a.S2 > 1280:
		return "S1 и S2: 0–1280"
	case a.S3 < 0 || a.S3 > 1280 || a.S4 < 0 || a.S4 > 1280:
		return "S3 и S4: 0–1280"
	}
	for i, r := range []string{a.H1Range, a.H2Range, a.H3Range, a.H4Range} {
		if r = strings.TrimSpace(r); r != "" && !obfsRangeRe.MatchString(r) {
			return fmt.Sprintf("H%d: диапазон задаётся как min-max", i+1)
		}
	}
	for _, f := range []struct{ name, v string }{
		{"ContentPaddingAddition", a.ContentPaddingAddition},
		{"RekeyAfterTime", a.RekeyAfterTime},
		{"RekeyTimeout", a.RekeyTimeout},
		{"RejectAfterTime", a.RejectAfterTime},
		{"KeepaliveTimeout", a.KeepaliveTimeout},
		{"MaxHandshakeAttempts", a.MaxHandshakeAttempts},
	} {
		v := strings.TrimSpace(f.v)
		if v == "" {
			continue
		}
		if !obfsNumRe.MatchString(v) && !obfsRangeRe.MatchString(v) {
			return f.name + ": число или диапазон min-max"
		}
		parts := strings.SplitN(v, "-", 2)
		for _, p := range parts {
			if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 65535 {
				return f.name + ": 0–65535"
			}
		}
	}
	if a.HeaderProtectionKey != "" {
		if b, err := base64.StdEncoding.DecodeString(a.HeaderProtectionKey); err != nil || len(b) != 32 {
			return "HeaderProtectionKey должен быть base64-ключом из 32 байт"
		}
		// При защите заголовков из S1–S4 берётся nonce (12 байт).
		if a.S1 < 12 || a.S2 < 12 || a.S3 < 12 || a.S4 < 12 {
			return "при заданном HeaderProtectionKey значения S1–S4 должны быть не меньше 12"
		}
	}
	return ""
}
