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
	// Сервер отвечает на рукопожатие, пинг, trace и Telegram.
	fw := newFakeWARP(t, true)
	pc := fw.listen(t)
	port := fw.port(pc)

	_, clientKey := keypair(t)
	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(fw.priv.PublicKey().Bytes()),
		AddressV4:     "172.16.0.2/32",
	}
	sc := NewScanner()
	if err := sc.Start(acct, ScanParams{
		Prefixes: []string{"127.0.0.1/32"}, Ports: []int{port},
		MaxCandidates: 1, Concurrency: 1, TimeoutMs: 3000, PPS: 1000,
		ProbeTG: true,
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := sc.State()
		if !st.Running {
			if len(st.Hits) != 1 {
				t.Fatalf("попаданий: %d (обработано %d из %d)", len(st.Hits), st.Done, st.Total)
			}
			h := st.Hits[0]
			if h.Endpoint != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
				t.Errorf("эндпоинт: %s", h.Endpoint)
			}
			// Локация — из trace Cloudflare (fake отвечает TEST/RU).
			if h.Colo != "TEST" || h.Loc != "RU" {
				t.Errorf("локация: colo=%q loc=%q", h.Colo, h.Loc)
			}
			if !h.TgOK {
				t.Error("Telegram внутри туннеля не подтверждён")
			}
			// Попадание без пинга не бывает: пинг обязателен (evaluate).
			if h.PingMs < 0 {
				t.Errorf("пинг: %d", h.PingMs)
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

// TestInsertSortedHit — попадания в таблице откликов: быстрый сверху.
func TestInsertSortedHit(t *testing.T) {
	var hits []ScanHit
	insertSortedHit(&hits, ScanHit{Endpoint: "c:1", RTTMs: 50})
	insertSortedHit(&hits, ScanHit{Endpoint: "a:1", RTTMs: 5})
	insertSortedHit(&hits, ScanHit{Endpoint: "b:1", RTTMs: 20})
	insertSortedHit(&hits, ScanHit{Endpoint: "d:1", RTTMs: 5}) // равный отклик
	want := []string{"a:1", "d:1", "b:1", "c:1"}
	if len(hits) != len(want) {
		t.Fatalf("попаданий: %d", len(hits))
	}
	for i, w := range want {
		if hits[i].Endpoint != w {
			t.Errorf("позиция %d: %s, ожидался %s", i, hits[i].Endpoint, w)
		}
	}
	for i := 1; i < len(hits); i++ {
		if hits[i-1].RTTMs > hits[i].RTTMs {
			t.Errorf("не по отклику: %d > %d", hits[i-1].RTTMs, hits[i].RTTMs)
		}
	}
}

// TestScanKeepsSavedObfs — обычный скан не меняет сохранённую
// обфускацию: её меняют только явные действия (автоподбор, диалог).
func TestScanKeepsSavedObfs(t *testing.T) {
	fw := newFakeWARP(t, false)
	pc := fw.listen(t)
	port := fw.port(pc)
	_, clientKey := keypair(t)
	acct := &Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(fw.priv.PublicKey().Bytes()),
		AddressV4:     "172.16.0.2/32",
		Obfs:          &AccountObfs{Jc: 9, Jmin: 11, Jmax: 22, Profile: "sip"},
	}
	sc := NewScanner()
	if err := sc.Start(acct, ScanParams{
		Prefixes: []string{"127.0.0.1/32"}, Ports: []int{port},
		MaxCandidates: 1, Concurrency: 1, TimeoutMs: 3000, PPS: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for sc.State().Running {
		if time.Now().After(deadline) {
			t.Fatal("скан не завершился")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if acct.Obfs == nil || acct.Obfs.Jc != 9 || acct.Obfs.Profile != "sip" {
		t.Errorf("сохранённая обфускация затёрта сканом: %+v", acct.Obfs)
	}
}

// Скан WARP по умолчанию берёт Jc/Jmin/Jmax/профиль/домен из активной
// обфускации учётной записи (как awg-manager), явные поля запроса важнее.
func TestScanDefaultsFromActiveObfs(t *testing.T) {
	acct := &Account{Obfs: &AccountObfs{
		Jc: 6, Jmin: 30, Jmax: 112, Profile: "dns", Domain: "storage.bunnycdn.com",
	}}
	p := (ScanParams{}).withAccountDefaults(acct)
	if p.Protocol != "awg" || p.Jc != 6 || p.Jmin != 30 || p.Jmax != 112 ||
		p.Profile != "dns" || p.Domain != "storage.bunnycdn.com" {
		t.Errorf("не взяты параметры активной обфускации: %+v", p)
	}
	over := (ScanParams{Profile: "stun", Domain: "x.test", Jc: 3, Jmin: 10, Jmax: 50}).withAccountDefaults(acct)
	if over.Profile != "stun" || over.Domain != "x.test" || over.Jc != 3 || over.Jmin != 10 || over.Jmax != 50 {
		t.Errorf("явные поля запроса перекрыты: %+v", over)
	}
	wg := (ScanParams{Protocol: "wg"}).withAccountDefaults(acct)
	if wg.Protocol != "wg" || wg.Jc != 0 || wg.Profile != "" {
		t.Errorf("WireGuard получил AWG-обфускацию: %+v", wg)
	}
	none := (ScanParams{}).withAccountDefaults(&Account{})
	if none.Jc != 4 || none.Jmin != 40 || none.Jmax != 70 || none.Profile != "quic_initial" {
		t.Errorf("умолчания без обфускации: %+v", none)
	}
}
