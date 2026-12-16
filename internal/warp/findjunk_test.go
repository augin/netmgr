package warp

import (
	"encoding/base64"
	"net"
	"testing"
	"time"
)

// TestFindJunkLoopback — подбор маскировки против UDP-ответчика на
// локальной петле: попытка с параметрами даёт попадание, состояние
// заполняется, остановка по порогу работает.
func TestFindJunkLoopback(t *testing.T) {
	_, clientKey := keypair(t)
	_, serverKey := keypair(t)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// Мусор и сигнатуры пропускаем, отвечаем на initiation.
			resp, err := fakeRespond(serverKey, buf[:n])
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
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
