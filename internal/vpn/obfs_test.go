package vpn

import "testing"

func TestGenerateAmnezia(t *testing.T) {
	for i := 0; i < 50; i++ {
		a := GenerateAmnezia()
		if a.Jc < 3 || a.Jc > 8 {
			t.Fatalf("Jc вне диапазона 3–8: %d", a.Jc)
		}
		if a.Jmin < 64 || a.Jmin > 128 {
			t.Fatalf("Jmin вне диапазона 64–128: %d", a.Jmin)
		}
		if a.Jmax < 256 || a.Jmax > 512 {
			t.Fatalf("Jmax вне диапазона 256–512: %d", a.Jmax)
		}
		if a.Jmin >= a.Jmax {
			t.Fatalf("Jmin должен быть меньше Jmax: %d >= %d", a.Jmin, a.Jmax)
		}
		if a.S1 < 15 || a.S1 > 32 || a.S2 < 15 || a.S2 > 32 {
			t.Fatalf("S1/S2 вне диапазона 15–32: %d/%d", a.S1, a.S2)
		}
		if a.S1+56 == a.S2 {
			t.Fatalf("S1+56 не должен равняться S2: S1=%d S2=%d", a.S1, a.S2)
		}
		bases := []uint32{100000000, 1200000000, 2400000000, 3600000000}
		for i, h := range []uint32{a.H1, a.H2, a.H3, a.H4} {
			if h < bases[i] || h > bases[i]+4000000 {
				t.Fatalf("H%d вне базы %d +0..4000000: %d", i+1, bases[i], h)
			}
		}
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
		"Jmin>Jmax": {Jc: 4, Jmin: 100, Jmax: 50},
		"Jc>255":    {Jc: 300, Jmin: 64, Jmax: 128},
		"отриц S1":  {Jc: 4, Jmin: 64, Jmax: 128, S1: -1},
	}
	for name, a := range bad {
		if msg := ValidateAmnezia(a); msg == "" {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
}
