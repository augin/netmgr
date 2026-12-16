package warp

import (
	"encoding/base64"
	"testing"
	"time"
)

// TestFindJunkLoopback — подбор маскировки против UDP-ответчика на
// локальной петле: попытка с параметрами даёт попадание, состояние
// заполняется, остановка по порогу работает.
func TestFindJunkLoopback(t *testing.T) {
	fw := newFakeWARP(t, false)
	pc := fw.listen(t)
	port := fw.port(pc)

	_, clientKey := keypair(t)
	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(fw.priv.PublicKey().Bytes()),
		AddressV4:     "172.16.0.2/32",
	}
	sc := NewScanner()
	if err := sc.FindJunkStart(acct, FindJunkParams{
		Prefixes: []string{"127.0.0.1/32"}, Ports: []int{port},
		PerSubnet: 1, Attempts: 3, Threshold: 100, Profile: "random",
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := sc.FindJunkState()
		if !st.Running {
			if st.Error != "" {
				t.Fatalf("ошибка подбора: %s", st.Error)
			}
			if len(st.Attempts) == 0 {
				t.Fatal("попыток нет")
			}
			if st.Best < 0 || st.Best >= len(st.Attempts) {
				t.Fatalf("лучшая попытка: %d", st.Best)
			}
			best := st.Attempts[st.Best]
			if best.Hits != best.Total || best.Pct != 100 {
				t.Errorf("лучшая попытка: %d/%d (%d%%)", best.Hits, best.Total, best.Pct)
			}
			if best.Jc < 4 || best.Jc > 6 || best.Jmin < 10 || best.Jmin > 50 {
				t.Errorf("параметры вне диапазонов: Jc %d, Jmin %d", best.Jc, best.Jmin)
			}
			// Порог 100% останавливает подбор после первой попытки.
			if len(st.Attempts) != 1 {
				t.Errorf("попыток: %d, ожидалась остановка по порогу", len(st.Attempts))
			}
			return
		}
		if time.Now().After(deadline) {
			sc.FindJunkStop()
			t.Fatal("подбор не завершился")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestFindJunkValidation(t *testing.T) {
	sc := NewScanner()
	if err := sc.FindJunkStart(&Account{PrivateKey: "x", PeerPublicKey: "y"},
		FindJunkParams{Profile: "no-such-profile"}); err == nil {
		t.Error("неизвестный профиль принят")
	}
	p, err := FindJunkParams{}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if p.Profile != "random" || p.Attempts != 10 || p.Threshold != 95 || p.PerSubnet != 2 {
		t.Errorf("умолчания: %+v", p)
	}
	// Отказ при пустом аккаунте.
	if err := sc.FindJunkStart(nil, FindJunkParams{}); err == nil {
		t.Error("подбор без аккаунта разрешён")
	}
}
