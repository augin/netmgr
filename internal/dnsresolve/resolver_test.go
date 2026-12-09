package dnsresolve

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeDoTServer — минимальный DNS-сервер поверх TLS для проверки
// пересылки запросов (RFC 7858).
func fakeDoTServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dns.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tlsRoots = x509.NewCertPool()
	tlsRoots.AddCert(leaf)
	t.Cleanup(func() { tlsRoots = nil })

	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(lb[:])
				msg := make([]byte, n)
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := make([]byte, len(msg))
				copy(resp, msg)
				flags := binary.BigEndian.Uint16(resp[2:4])
				flags |= 0x8080
				flags &^= 0x000F
				binary.BigEndian.PutUint16(resp[2:4], flags)
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func testQuery(name string) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	return msg
}

func TestForwardDoT(t *testing.T) {
	addr, stop := fakeDoTServer(t)
	defer stop()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := net.LookupPort("tcp", port)

	server := Server{ID: "s1", Type: TypeDoT, Address: host, Port: p, FQDN: "localhost"}
	resp, err := forward(server, testQuery("example.com"))
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 0 {
		t.Errorf("ожидался ответ NOERROR, флаги %x", flags)
	}
}

func TestForwardUnreachable(t *testing.T) {
	server := Server{ID: "s2", Type: TypeDoT, Address: "127.0.0.1", Port: 59999, FQDN: "localhost"}
	if _, err := forward(server, testQuery("example.com")); err == nil {
		t.Error("запрос к недоступному серверу должен завершаться ошибкой")
	}
}

func TestServerValidateAndParse(t *testing.T) {
	// Нормализация и валидация сервера.
	s := Server{ID: "a", Type: TypeDoT, Address: "1.1.1.1"}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	if s.Port != 853 || s.FQDN != "1.1.1.1" {
		t.Errorf("нормализация: %+v", s)
	}

	// Разбор строковой спецификации (совместимость).
	parsed := parseSpec("9.9.9.9@8853#dns.quad9.net")
	if parsed.Address != "9.9.9.9" || parsed.Port != 8853 || parsed.FQDN != "dns.quad9.net" || parsed.Type != TypeDoT {
		t.Errorf("parseSpec: %+v", parsed)
	}

	bad := []Server{
		{ID: "x", Type: "doh", Address: "1.1.1.1"},
		{ID: "x", Type: TypePlain, Address: "dns.local"},
		{ID: "x", Type: TypePlain, Address: "1.1.1.1", Port: 70000},
		{ID: "x", Type: TypePlain, Address: "1.1.1.1", Interface: "плохое имя"},
		{ID: "x", Type: TypePlain, Address: "1.1.1.1", Domain: "bad domain"},
	}
	for i, sv := range bad {
		sv := sv
		if err := sv.validate(); err == nil {
			t.Errorf("сервер %d должен быть отклонён", i)
		}
	}
}

func TestDomainMatching(t *testing.T) {
	s := Server{Domain: "ru"}
	if !s.Matches("example.ru") || !s.Matches("www.example.ru") || !s.Matches("ru") {
		t.Error("суффикс домена должен совпадать")
	}
	if s.Matches("example.com") || s.Matches("notru") {
		t.Error("чужие домены не должны совпадать")
	}

	// При выборе сервера доменные — вперёд, отSpecificного к общим.
	servers := []Server{
		{ID: "1", Address: "1.1.1.1"},
		{ID: "2", Address: "2.2.2.2", Domain: "ru"},
		{ID: "3", Address: "3.3.3.3", Domain: "example.ru"},
	}
	got := rangeFor(servers, "www.example.ru")
	if got[0].ID != "3" || got[1].ID != "2" || got[2].ID != "1" {
		t.Errorf("порядок серверов: %+v", got)
	}
}

func TestValidateSettings(t *testing.T) {
	ok := Settings{Mode: ModeManaged, Servers: []Server{{ID: "a", Type: TypeDoT, Address: "1.1.1.1", FQDN: "cloudflare-dns.com"}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("корректные настройки отклонены: %v", err)
	}
	system := Settings{Mode: ModeSystem}
	if err := system.Validate(); err != nil {
		t.Errorf("режим system отклонён: %v", err)
	}
	// Совместимость: старый режим manual с серверами без идентификаторов.
	old := Settings{Mode: "manual", Servers: []Server{{Address: "1.1.1.1"}, {Address: "8.8.8.8"}}}
	if err := old.Validate(); err != nil {
		t.Errorf("старый формат должен приниматься: %v", err)
	}
	if old.Mode != ModeManaged || old.Servers[0].ID == "" || old.Servers[0].Type != TypePlain {
		t.Errorf("нормализация старого формата: %+v", old)
	}

	bad := Settings{Mode: "doh"}
	if err := bad.Validate(); err == nil {
		t.Error("неизвестный режим должен отклоняться")
	}
	empty := Settings{Mode: ModeManaged}
	if err := empty.Validate(); err == nil {
		t.Error("managed без серверов должен отклоняться")
	}
}

func TestUnmarshalCompat(t *testing.T) {
	// Старый строковый формат из состояния.
	var s Server
	if err := s.UnmarshalJSON([]byte(`"1.1.1.1@853#cloudflare-dns.com"`)); err != nil {
		t.Fatal(err)
	}
	if s.Address != "1.1.1.1" || s.Type != TypeDoT || s.FQDN != "cloudflare-dns.com" {
		t.Errorf("разбор старого формата: %+v", s)
	}
}

func TestServfailAndQuestion(t *testing.T) {
	q := testQuery("example.com")
	if got := QuestionName(q); got != "example.com" {
		t.Errorf("QuestionName = %q", got)
	}
	resp := servfail(q)
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 2 {
		t.Errorf("ожидался ответ SERVFAIL, флаги %x", flags)
	}
}

func TestAllowedSource(t *testing.T) {
	if !allowedSource(net.ParseIP("10.1.0.3")) || !allowedSource(net.ParseIP("127.0.0.1")) ||
		!allowedSource(net.ParseIP("192.168.1.5")) {
		t.Error("локальные адреса должны приниматься")
	}
	if allowedSource(net.ParseIP("185.18.6.47")) || allowedSource(net.ParseIP("8.8.8.8")) {
		t.Error("внешние адреса не должны обслуживаться")
	}
}
