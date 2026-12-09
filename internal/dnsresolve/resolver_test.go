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
// leafCert разбирает сертификат из tls.Certificate для пула доверия.
func leafCert(t *testing.T, cert tls.Certificate) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func fakeDoTServer(t *testing.T) (addr string, stop func(), cert tls.Certificate) {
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
	cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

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
				// Ответ: тот же запрос с QR=1 и RCODE=0 (NOERROR).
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
	return ln.Addr().String(), func() { ln.Close() }, cert
}

func testQuery() []byte {
	// A-запрос для example.com.
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split("example.com", ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	return msg
}

func TestForwardDoT(t *testing.T) {
	addr, stop, cert := fakeDoTServer(t)
	defer stop()

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leafCert(t, cert))
	resp, err := forwardDoT(host+"@"+port+"#localhost", testQuery(), pool)
	if err != nil {
		t.Fatalf("forwardDoT: %v", err)
	}
	if len(resp) < 12 {
		t.Fatalf("слишком короткий ответ: %x", resp)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		t.Errorf("в ответе нет флага QR: %x", flags)
	}
	if rcode := flags & 0x000F; rcode != 0 {
		t.Errorf("rcode = %d, ожидался NOERROR", rcode)
	}
}

func TestForwardDoTUnreachable(t *testing.T) {
	if _, err := forwardDoT("127.0.0.1@59999#localhost", testQuery(), nil); err == nil {
		t.Error("запрос к недоступному серверу должен завершаться ошибкой")
	}
}

func TestParseDoT(t *testing.T) {
	cases := []struct {
		spec string
		addr string
		port string
		sni  string
		bad  bool
	}{
		{"1.1.1.1@853#cloudflare-dns.com", "1.1.1.1", "853", "cloudflare-dns.com", false},
		{"8.8.8.8", "8.8.8.8", "853", "8.8.8.8", false},
		{"dns.google", "dns.google", "853", "dns.google", false},
		{"9.9.9.9@8853#dns.quad9.net", "9.9.9.9", "8853", "dns.quad9.net", false},
		{"", "", "", "", true},
		{"bad host@853", "", "", "", true},
		{"1.1.1.1@99999#x", "", "", "", true},
	}
	for _, tc := range cases {
		addr, port, sni, err := parseDoT(tc.spec)
		if tc.bad {
			if err == nil {
				t.Errorf("%q должен быть отклонён", tc.spec)
			}
			continue
		}
		if err != nil || addr != tc.addr || port != tc.port || sni != tc.sni {
			t.Errorf("parseDoT(%q) = (%q,%q,%q,%v), ожидалось (%q,%q,%q)",
				tc.spec, addr, port, sni, err, tc.addr, tc.port, tc.sni)
		}
	}
}

func TestValidateSettings(t *testing.T) {
	ok := Settings{Mode: ModeDoT, Servers: []string{"1.1.1.1@853#cloudflare-dns.com"}}
	if err := ok.Validate(); err != nil {
		t.Errorf("корректные настройки отклонены: %v", err)
	}
	manual := Settings{Mode: ModeManual, Servers: []string{"1.1.1.1", "8.8.8.8"}}
	if err := manual.Validate(); err != nil {
		t.Errorf("ручной режим отклонён: %v", err)
	}
	system := Settings{Mode: ModeSystem}
	if err := system.Validate(); err != nil {
		t.Errorf("режим system отклонён: %v", err)
	}

	bad := []Settings{
		{Mode: "doh", Servers: []string{"https://dns.google/dns-query"}},
		{Mode: ModeManual, Servers: nil},
		{Mode: ModeManual, Servers: []string{"dns.local"}},
		{Mode: ModeDoT, Servers: []string{"@853#x"}},
	}
	for i, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("настройки %d должны быть отклонены", i)
		}
	}
}

func TestServfailAndQuestion(t *testing.T) {
	q := testQuery()
	if got := QuestionName(q); got != "example.com" {
		t.Errorf("QuestionName = %q", got)
	}
	resp := servfail(q)
	if resp == nil || len(resp) != len(q) {
		t.Fatalf("servfail вернул некорректный ответ")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 2 {
		t.Errorf("ожидался ответ SERVFAIL, флаги %x", flags)
	}
}

func TestAllowedSource(t *testing.T) {
	if !allowedSource(net.ParseIP("10.1.0.3")) || !allowedSource(net.ParseIP("127.0.0.1")) ||
		!allowedSource(net.ParseIP("192.168.1.5")) || !allowedSource(net.ParseIP("172.16.0.9")) {
		t.Error("локальные адреса должны приниматься")
	}
	if allowedSource(net.ParseIP("185.18.6.47")) || allowedSource(net.ParseIP("8.8.8.8")) {
		t.Error("внешние адреса не должны обслуживаться")
	}
}
