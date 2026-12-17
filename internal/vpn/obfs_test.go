package vpn

import (
	"encoding/base64"
	"regexp"
	"testing"
)

func TestGenerateAmneziaVersions(t *testing.T) {
	rngRe := regexp.MustCompile(`^\d+-\d+$`)
	for _, v := range []string{"1.0", "1.5", "2.0", "3.0", "3.1"} {
		for i := 0; i < 20; i++ {
			a, err := GenerateAmneziaVersion(v)
			if err != nil {
				t.Fatalf("%s: %v", v, err)
			}
			if a.Jc < 3 || a.Jc > 8 || a.Jmin < 64 || a.Jmin > 128 ||
				a.Jmax < 256 || a.Jmax > 512 {
				t.Fatalf("%s: диапазоны Jc/Jmin/Jmax: %+v", v, a)
			}
			if a.Jmin >= a.Jmax {
				t.Fatalf("%s: Jmin >= Jmax", v)
			}
			if a.S1 < 15 || a.S1 > 32 || a.S2 < 15 || a.S2 > 32 {
				t.Fatalf("%s: S1/S2: %d/%d", v, a.S1, a.S2)
			}
			if msg := ValidateAmnezia(a); msg != "" {
				t.Fatalf("%s: сгенерированные не прошли проверку: %s", v, msg)
			}
			switch v {
			case "1.0":
				if a.I1 != "" || a.H1 == 0 || a.H1Range != "" {
					t.Errorf("1.0: лишние поля: %+v", a)
				}
			case "1.5":
				if a.I1 == "" || a.H1 == 0 {
					t.Errorf("1.5: нет сигнатуры I1 или H: %+v", a)
				}
			case "2.0":
				for _, r := range []string{a.H1Range, a.H2Range, a.H3Range, a.H4Range} {
					if !rngRe.MatchString(r) {
						t.Errorf("2.0: H не диапазон: %q", r)
					}
				}
				if a.H1 != 0 {
					t.Errorf("2.0: числовой H1 не пуст")
				}
			case "3.0", "3.1":
				if a.S3 < 12 || a.S4 < 12 || a.S1 < 12 || a.S2 < 12 {
					t.Errorf("3.x: S < 12: %+v", a)
				}
				if a.HeaderProtectionKey == "" || a.ContentPaddingAddition == "" ||
					a.RekeyAfterTime == "" || a.MaxHandshakeAttempts == "" {
					t.Errorf("3.x: нет параметров 3.0: %+v", a)
				}
				if b, err := base64.StdEncoding.DecodeString(a.HeaderProtectionKey); err != nil || len(b) != 32 {
					t.Errorf("3.x: ключ заголовков не 32 байта: %q", a.HeaderProtectionKey)
				}
				if a.H1 != 1 || a.H4 != 4 {
					t.Errorf("3.x: H должны быть 1..4: %d..%d", a.H1, a.H4)
				}
				if v == "3.0" && (a.RandomTrailers || a.DisableCookies) {
					t.Errorf("3.0: флаги 3.1 не должны быть включены")
				}
				if v == "3.1" && (!a.RandomTrailers || !a.DisableCookies) {
					t.Errorf("3.1: нет флагов 3.1")
				}
			}
			// Версия конфига распознаётся классификатором.
			tun := &Tunnel{Amnezia: a}
			want := "AWG " + v
			if got := tun.AWGVersion(); got != want {
				t.Errorf("классификация %s: %s, ожидалось %s", v, got, want)
			}
		}
	}
	// Неизвестная версия — ошибка.
	if _, err := GenerateAmneziaVersion("9.9"); err == nil {
		t.Error("неизвестная версия принята")
	}
	// Пустая версия — последняя (3.1).
	a, err := GenerateAmneziaVersion("")
	if err != nil || !a.RandomTrailers || !a.DisableCookies {
		t.Errorf("пустая версия не дала 3.1: %+v, %v", a, err)
	}
}

func TestValidateAmnezia(t *testing.T) {
	if msg := ValidateAmnezia(nil); msg != "" {
		t.Errorf("nil: %q", msg)
	}
	if msg := ValidateAmnezia(GenerateAmnezia()); msg != "" {
		t.Errorf("сгенерированные: %q", msg)
	}
	bad := map[string]*AmneziaParams{
		"Jmin>Jmax":  {Jc: 4, Jmin: 100, Jmax: 50},
		"Jc>255":     {Jc: 300, Jmin: 64, Jmax: 128},
		"отриц S1":   {Jc: 4, Jmin: 64, Jmax: 128, S1: -1},
		"H-диапазон": {Jc: 4, Jmin: 64, Jmax: 128, H1Range: "abc"},
		"ключ HP":    {Jc: 4, Jmin: 64, Jmax: 128, HeaderProtectionKey: "bad", S1: 20, S2: 20, S3: 20, S4: 20},
	}
	for name, a := range bad {
		if msg := ValidateAmnezia(a); msg == "" {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
}
