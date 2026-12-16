package vpn

import "math/rand"

// GenerateAmnezia возвращает случайные параметры обфускации AWG.
// Диапазоны — как в awg-manager (frontend/src/lib/utils/asc-generator.ts,
// эталон AmneziaWG-Architect):
//
//	Jc:   3–8;
//	Jmin: 64–128;
//	Jmax: 256–512 (всегда больше Jmin);
//	S1:   15–32, S2: 15–32 (S1+56 ≠ S2: оба значения не больше 32,
//	      поэтому равенство невозможно);
//	H1–H4: из разнесённых баз 1e8 / 1.2e9 / 2.4e9 / 3.6e9 с отступом
//	      до 4 млн — диапазоны не пересекаются, значения уникальны.
func GenerateAmnezia() *AmneziaParams {
	bases := [4]uint32{100000000, 1200000000, 2400000000, 3600000000}
	offset := func() uint32 { return uint32(rand.Intn(4000001)) }
	return &AmneziaParams{
		Jc:   3 + rand.Intn(6),
		Jmin: 64 + rand.Intn(65),
		Jmax: 256 + rand.Intn(257),
		S1:   15 + rand.Intn(18),
		S2:   15 + rand.Intn(18),
		H1:   bases[0] + offset(),
		H2:   bases[1] + offset(),
		H3:   bases[2] + offset(),
		H4:   bases[3] + offset(),
	}
}

// ValidateAmnezia проверяет параметры обфускации перед сохранением.
func ValidateAmnezia(a *AmneziaParams) string {
	switch {
	case a == nil:
		return ""
	case a.Jc < 0 || a.Jc > 255:
		return "Jc: 0–255"
	case a.Jmin < 0 || a.Jmax < 0:
		return "Jmin и Jmax не могут быть отрицательными"
	case a.Jmin > a.Jmax:
		return "Jmin не может быть больше Jmax"
	case a.S1 < 0 || a.S1 > 1280 || a.S2 < 0 || a.S2 > 1280:
		return "S1 и S2: 0–1280"
	}
	return ""
}
