package warp

import (
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestBuildCandidates(t *testing.T) {
	// Малое пространство (8 хостов × 2 порта = 16): полный перебор.
	c := buildCandidates([]string{"192.0.2.0/29"}, []int{2408, 500}, 5)
	if len(c) != 5 {
		t.Fatalf("с ограничением: %d кандидатов, ожидалось 5", len(c))
	}
	c = buildCandidates([]string{"192.0.2.0/29"}, []int{2408, 500}, 100)
	if len(c) != 16 {
		t.Fatalf("без ограничения: %d кандидатов, ожидалось 16", len(c))
	}
	seen := map[string]bool{}
	for _, ep := range c {
		if seen[ep.String()] {
			t.Errorf("повтор %s", ep)
		}
		seen[ep.String()] = true
	}
	// Огромное пространство (/8 × 54 порта): случайная выборка.
	c = buildCandidates([]string{"8.0.0.0/8"}, DefaultPorts, 10)
	if len(c) != 10 {
		t.Fatalf("выборка: %d кандидатов, ожидалось 10", len(c))
	}
	seen = map[string]bool{}
	for _, ep := range c {
		if seen[ep.String()] {
			t.Errorf("повтор в выборке %s", ep)
		}
		seen[ep.String()] = true
	}
	// Мусорные входные данные.
	if c := buildCandidates([]string{"нет-сети"}, []int{1}, 5); c != nil {
		t.Errorf("мусорный префикс: %v", c)
	}
	if c := buildCandidates([]string{"192.0.2.0/24"}, nil, 5); c != nil {
		t.Errorf("нет портов: %v", c)
	}
}

// TestScannerFindsResponder — сканер против UDP-ответчика на локальной
// петле: попадание означает успешное рукопожатие.
func TestScannerFindsResponder(t *testing.T) {
	_, clientKey := keypair(t)
	_, serverKey := keypair(t)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	// Ответчик: на initiation — валидный ответ.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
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
	err = sc.Start(acct, ScanParams{
		Prefixes: []string{"127.0.0.1/32"}, Ports: []int{port},
		MaxCandidates: 1, Concurrency: 1, TimeoutMs: 3000, PPS: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		st := sc.State()
		if !st.Running {
			if len(st.Hits) != 1 {
				t.Fatalf("попаданий: %d (обработано %d из %d)", len(st.Hits), st.Done, st.Total)
			}
			if st.Hits[0].Endpoint != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
				t.Errorf("эндпоинт: %s", st.Hits[0].Endpoint)
			}
			if st.Hits[0].RTTMs < 0 || st.Hits[0].RTTMs > 3000 {
				t.Errorf("RTT: %d мс", st.Hits[0].RTTMs)
			}
			return
		}
		if time.Now().After(deadline) {
			sc.Stop()
			t.Fatal("скан не завершился")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestScannerRequiresAccount — без учётной записи скан не стартует.
func TestScannerRequiresAccount(t *testing.T) {
	sc := NewScanner()
	if err := sc.Start(nil, ScanParams{}); err == nil {
		t.Error("скан без учётной записи разрешён")
	}
	if err := sc.Start(&Account{}, ScanParams{}); err == nil {
		t.Error("скан с пустой учётной записью разрешён")
	}
	// Повторный запуск — отказ.
	_, clientKey := keypair(t)
	_, serverKey := keypair(t)
	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
	}
	// Висящий скан: неотвечающий адрес с длинным таймаутом.
	if err := sc.Start(acct, ScanParams{
		Prefixes: []string{"192.0.2.0/32"}, Ports: []int{1},
		MaxCandidates: 4, Concurrency: 1, TimeoutMs: 5000, PPS: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	if err := sc.Start(acct, ScanParams{}); err == nil {
		t.Error("повторный запуск разрешён")
	}
	sc.Stop()
}

// TestScannerRejectsUnknownIface — несуществующий интерфейс выхода
// сканер не запускает.
func TestScannerRejectsUnknownIface(t *testing.T) {
	_, clientKey := keypair(t)
	_, serverKey := keypair(t)
	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
	}
	sc := NewScanner()
	err := sc.Start(acct, ScanParams{
		Iface: "e2e-no-such-if", Prefixes: []string{"192.0.2.0/32"},
		Ports: []int{1}, MaxCandidates: 1,
	})
	if err == nil {
		t.Fatal("скан с несуществующим интерфейсом разрешён")
	}
}
