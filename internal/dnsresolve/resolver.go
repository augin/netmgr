package dnsresolve

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// tlsRoots позволяет тестам подменить доверенные сертификаты TLS
// (nil — системные).
var tlsRoots *x509.CertPool

// dnsTimeout — таймаут запроса к апстрим-серверу.
const dnsTimeout = 5 * time.Second

// Resolver — локальный DNS-форвардер. Слушает :53, обслуживает запросы
// из локальных сетей и пересылает их выбранным серверам: обычным (UDP/TCP)
// или с шифрованием DoT (RFC 7858). Каждый сервер можно привязать
// к интерфейсу — запросы уйдут через него.
type Resolver struct {
	mu       sync.Mutex
	settings Settings
	udp      *net.UDPConn
	tcp      net.Listener
	wg       sync.WaitGroup
	logf     func(format string, args ...any)
}

// New создаёт форвардер.
func New(logf func(format string, args ...any)) *Resolver {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Resolver{logf: logf}
}

// Apply приводит форвардер в соответствие настройкам: при режиме
// managed слушатель запускается (или перезапускается при изменении
// списка серверов), иначе останавливается.
func (r *Resolver) Apply(s Settings) error {
	if s.Mode != ModeManaged {
		r.Stop()
		return nil
	}
	r.mu.Lock()
	same := r.runningLocked() && sameServers(r.settings.Servers, s.Servers)
	r.mu.Unlock()
	if same {
		return nil
	}
	r.Stop()
	return r.Start(s)
}

// Start запускает слушатели UDP и TCP на :53.
func (r *Resolver) Start(s Settings) error {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 53})
	if err != nil {
		return fmt.Errorf("не удалось занять UDP :53: %w", err)
	}
	tcp, err := net.Listen("tcp4", "0.0.0.0:53")
	if err != nil {
		udp.Close()
		return fmt.Errorf("не удалось занять TCP :53: %w", err)
	}

	r.mu.Lock()
	r.settings = s
	r.udp = udp
	r.tcp = tcp
	r.mu.Unlock()

	r.wg.Add(2)
	go r.serveUDP(udp)
	go r.serveTCP(tcp)
	r.logf("DNS-форвардер запущен: серверов %d", len(s.Servers))
	return nil
}

// Stop останавливает форвардер.
func (r *Resolver) Stop() {
	r.mu.Lock()
	udp, tcp := r.udp, r.tcp
	r.udp, r.tcp = nil, nil
	r.mu.Unlock()

	if udp != nil {
		udp.Close()
	}
	if tcp != nil {
		tcp.Close()
	}
	r.wg.Wait()
}

// Running сообщает, работает ли форвардер.
func (r *Resolver) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runningLocked()
}

func (r *Resolver) runningLocked() bool {
	return r.udp != nil || r.tcp != nil
}

// Servers возвращает текущие серверы.
func (r *Resolver) Servers() []Server {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Server(nil), r.settings.Servers...)
}

func sameServers(a, b []Server) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// allowedSource — запросы принимаются только из локальных сетей,
// чтобы форвардер не стал открытым резолвером для интернета.
func allowedSource(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func (r *Resolver) serveUDP(conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg := make([]byte, n)
		copy(msg, buf[:n])
		go func(msg []byte, addr *net.UDPAddr) {
			if !allowedSource(addr.IP) {
				return // внешним источникам не отвечаем вовсе
			}
			resp := r.handle(msg)
			if resp != nil {
				_, _ = conn.WriteToUDP(resp, addr)
			}
		}(msg, addr)
	}
}

func (r *Resolver) serveTCP(listener net.Listener) {
	defer r.wg.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go r.handleTCP(conn)
	}
}

func (r *Resolver) handleTCP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && !allowedSource(addr.IP) {
		return
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	length := binary.BigEndian.Uint16(lenBuf[:])
	if length == 0 || length > 4096 {
		return
	}
	msg := make([]byte, length)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return
	}
	resp := r.handle(msg)
	if resp == nil {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

// handle обрабатывает один DNS-запрос.
func (r *Resolver) handle(msg []byte) []byte {
	r.mu.Lock()
	servers := append([]Server(nil), r.settings.Servers...)
	r.mu.Unlock()
	if len(servers) == 0 {
		return servfail(msg)
	}

	qname := QuestionName(msg)
	var lastErr error
	for _, server := range rangeFor(servers, qname) {
		resp, err := forward(server, msg)
		if err != nil {
			lastErr = err
			continue
		}
		return resp
	}
	r.logf("DNS: %s: апстримы недоступны: %v", qname, lastErr)
	return servfail(msg)
}

// rangeFor упорядочивает серверы для имени запроса: серверы с
// подходящим доменом — вперёд (от болееSpecificного к общим),
// затем остальные в порядке списка.
func rangeFor(servers []Server, qname string) []Server {
	var matched, rest []Server
	for _, s := range servers {
		if s.Domain != "" && s.Matches(qname) {
			matched = append(matched, s)
		} else {
			rest = append(rest, s)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool {
		return len(matched[i].Domain) > len(matched[j].Domain)
	})
	return append(matched, rest...)
}

// forward пересылает запрос выбранному серверу.
func forward(server Server, msg []byte) ([]byte, error) {
	switch server.Type {
	case TypeDoT:
		return forwardDoT(server, msg)
	default:
		return forwardPlain(server, msg)
	}
}

// forwardPlain пересылает запрос обычному DNS-серверу (UDP с фолбэком
// на TCP при усечённом ответе).
func forwardPlain(server Server, msg []byte) ([]byte, error) {
	conn, err := dial("udp", server.Addr(), server.Interface)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))

	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	// TC=1 — ответ усечён, повторяем по TCP.
	if n >= 4 && binary.BigEndian.Uint16(resp[2:4])&0x0200 != 0 {
		return forwardTCP(server, msg)
	}
	out := make([]byte, n)
	copy(out, resp)
	return out, nil
}

func forwardTCP(server Server, msg []byte) ([]byte, error) {
	conn, err := dial("tcp", server.Addr(), server.Interface)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(msg)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	return readTCPMessage(conn)
}

// forwardDoT пересылает запрос апстриму поверх TLS (RFC 7858).
func forwardDoT(server Server, msg []byte) ([]byte, error) {
	raw, err := dial("tcp", server.Addr(), server.Interface)
	if err != nil {
		return nil, err
	}
	fqdn := server.FQDN
	if fqdn == "" {
		fqdn = server.Address
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: fqdn,
		MinVersion: tls.VersionTLS12,
		RootCAs:    tlsRoots,
	})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))
	if err := conn.Handshake(); err != nil {
		return nil, fmt.Errorf("DoT %s: %w", server.Addr(), err)
	}

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(msg)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	return readTCPMessage(conn)
}

func readTCPMessage(conn net.Conn) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(lenBuf[:])
	if length == 0 || length > 4096 {
		return nil, fmt.Errorf("некорректный ответ апстрима")
	}
	resp := make([]byte, length)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// dial устанавливает соединение; при заданном интерфейсе соединение
// привязывается к нему (SO_BINDTODEVICE) — запросы уходят через него.
func dial(network, addr, iface string) (net.Conn, error) {
	d := &net.Dialer{Timeout: dnsTimeout}
	if iface != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var opErr error
			if err := c.Control(func(fd uintptr) {
				opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}); err != nil {
				return err
			}
			return opErr
		}
	}
	return d.Dial(network, addr)
}

// servfail формирует ответ SERVFAIL на запрос.
func servfail(msg []byte) []byte {
	if len(msg) < 12 {
		return nil
	}
	resp := make([]byte, len(msg))
	copy(resp, msg)
	// QR=1 (ответ), RA=1, RCODE=2 (server failure).
	flags := binary.BigEndian.Uint16(resp[2:4])
	flags |= 0x8080
	flags = (flags &^ 0x000F) | 2
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// QuestionName извлекает имя первого вопроса (для журнала и отладки).
func QuestionName(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	i := 12
	var labels []string
	for i < len(msg) {
		l := int(msg[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(msg) {
			return ""
		}
		labels = append(labels, string(msg[i:i+l]))
		i += l
	}
	return strings.Join(labels, ".")
}
