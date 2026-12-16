package warp

// fakeWARP — тестовый «сервер WARP» на локальной петле: рукопожатие
// и ответы на все внутренние пробы (ICMP-эхо, TCP trace и Telegram),
// как у настоящего, только без сети.

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"sync"
	"testing"
)

// fakeWARP — сервер: рукопожатие + внутренние пробы.
type fakeWARP struct {
	priv *ecdh.PrivateKey

	mu       sync.Mutex
	sessions map[uint32]*fwSession // свой localIdx → ключи транспорта
	flows    map[fwFlowKey]*fwFlow // внутренние TCP-соединения
	tg       bool                  // отвечать SYN-ACK на Telegram (443)
	logf     func(string, ...any)  // отладка
}

type fwSession struct {
	send []byte // сервер → клиент
	recv []byte // клиент → сервер
	ctr  uint64
}

type fwFlowKey struct {
	sport uint16
	dport uint16
}

type fwFlow struct {
	srvIss   uint32 // seq сервера (SYN)
	srvNext  uint32 // следующий seq сервера
	respSent bool
	ipID     uint16
}

// sendTCP — сегмент сервера внутри IP-заголовка (как у клиента).
func (f *fakeWARP) sendTCP(flow *fwFlow, src, dst [4]byte, sport, dport uint16,
	seq, ack uint32, flags byte, data []byte, send func([]byte)) {
	flow.ipID++
	tcp := buildTCP(src, dst, sport, dport, seq, ack, flags, data)
	send(buildIPv4(src, dst, flow.ipID, 6, tcp))
}

// newFakeWARP создаёт сервер; tg=true — отвечает на TCP к Telegram.
func newFakeWARP(t *testing.T, tg bool) *fakeWARP {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeWARP{
		priv: k, sessions: map[uint32]*fwSession{},
		flows: map[fwFlowKey]*fwFlow{}, tg: tg,
	}
}

// listen поднимает UDP-слушатель и цикл обработки.
func (f *fakeWARP) listen(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			f.handle(pc, pkt, addr)
		}
	}()
	return pc
}

// port — порт слушателя.
func (f *fakeWARP) port(pc net.PacketConn) int {
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func (f *fakeWARP) handle(pc net.PacketConn, pkt []byte, addr net.Addr) {
	if len(pkt) < 1 {
		return
	}
	switch {
	case pkt[0] == wgMsgInit && len(pkt) == wgInitLen:
		f.handshake(pc, pkt, addr)
	case pkt[0] == 4 && len(pkt) >= 32:
		f.transport(pc, pkt, addr)
	default:
		if f.logf != nil {
			f.logf("сервер: незнакомый пакет тип=%d длина=%d", pkt[0], len(pkt))
		}
	}
}

// handshake — ответ на рукопожатие + сохранение ключей транспорта.
func (f *fakeWARP) handshake(pc net.PacketConn, pkt []byte, addr net.Addr) {
	resp, svSend, svRecv, err := fakeHandshake(f.priv, pkt)
	if err != nil {
		return
	}
	// localIdx сервера — поля [4:8] ответа.
	var idx [4]byte
	copy(idx[:], resp[4:8])
	f.mu.Lock()
	f.sessions[le32(idx)] = &fwSession{send: svSend, recv: svRecv}
	f.mu.Unlock()
	_, _ = pc.WriteTo(resp, addr)
}

// transport — внутренние пакеты: ICMP-эхо и мини-TCP.
func (f *fakeWARP) transport(pc net.PacketConn, pkt []byte, addr net.Addr) {
	var ridx [4]byte
	copy(ridx[:], pkt[4:8])
	f.mu.Lock()
	s := f.sessions[le32(ridx)]
	f.mu.Unlock()
	if s == nil {
		return
	}
	ctr := le64(pkt[8:16])
	plain, err := aeadOpen(s.recv, ctr, pkt[16:], nil)
	if err != nil {
		if f.logf != nil {
			f.logf("сервер: транспорт не расшифровался: %v", err)
		}
		return
	}
	inner, err := parseInner(plain)
	if err != nil {
		if f.logf != nil {
			f.logf("сервер: разбор inner: %v (len=%d, первые байты=%x, ctr=%d, len-msg=%d)",
				err, len(plain), plain[:min(16, len(plain))], ctr, len(pkt))
		}
		return
	}
	send := func(ip []byte) {
		f.mu.Lock()
		msg := fwSeal(s, ip)
		f.mu.Unlock()
		_, _ = pc.WriteTo(msg, addr)
	}
	switch {
	case inner.proto == 1 && inner.icmpType == 8:
		send(fwEchoReply(plain))
	case inner.proto == 6 && inner.tcpFlags&tcpSYN != 0:
		f.onSYN(inner, send)
	case inner.proto == 6 && len(inner.tcpData) > 0:
		f.onData(inner, send)
	}
}

// onSYN — SYN-ACK; на порту 80 включён ответ trace, на 443 (tg) — только
// подтверждение соединения.
func (f *fakeWARP) onSYN(p innerPkt, send func([]byte)) {
	key := fwFlowKey{sport: p.tcpSport, dport: p.tcpDport}
	f.mu.Lock()
	flow, ok := f.flows[key]
	if !ok {
		flow = &fwFlow{srvIss: randUint32()}
		f.flows[key] = flow
	}
	f.mu.Unlock()
	if f.logf != nil {
		f.logf("сервер: SYN sport=%d dport=%d seq=%d", p.tcpSport, p.tcpDport, p.tcpSeq)
	}
	// SYN-ACK: seq = srvIss, ack = client seq + 1.
	f.sendTCP(flow, f.srcOf(p), p.src, p.tcpDport, p.tcpSport,
		flow.srvIss, p.tcpSeq+1, tcpSYN|tcpACK, nil, send)
	flow.srvNext = flow.srvIss + 1
}

// onData — HTTP-ответ trace на запрос клиента.
func (f *fakeWARP) onData(p innerPkt, send func([]byte)) {
	key := fwFlowKey{sport: p.tcpSport, dport: p.tcpDport}
	f.mu.Lock()
	flow := f.flows[key]
	f.mu.Unlock()
	if f.logf != nil {
		f.logf("сервер: данные sport=%d dport=%d len=%d", p.tcpSport, p.tcpDport, len(p.tcpData))
	}
	if flow == nil || p.tcpDport != 80 {
		return
	}
	body := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" +
		"colo=TEST\r\nloc=RU\r\nwarp=on\r\nip=198.51.100.7\r\n"
	if !flow.respSent {
		flow.respSent = true
		flow.srvNext = flow.srvIss + 1 + uint32(len(body))
		ack := p.tcpSeq + uint32(len(p.tcpData))
		f.sendTCP(flow, f.srcOf(p), p.src, p.tcpDport, p.tcpSport,
			flow.srvIss+1, ack, tcpPSH|tcpACK, []byte(body), send)
		// FIN завершает соединение.
		f.sendTCP(flow, f.srcOf(p), p.src, p.tcpDport, p.tcpSport,
			flow.srvNext, ack, tcpFIN|tcpACK, nil, send)
	}
}

// srcOf — адрес «сервера» в ответе: это адрес назначения запроса
// (trace, Telegram или пинговый шлюз).
func (f *fakeWARP) srcOf(p innerPkt) [4]byte {
	return p.dst
}

// fwSeal — шифрование ответа ключом сервера.
func fwSeal(s *fwSession, ip []byte) []byte {
	pad := (16 - len(ip)%16) % 16
	padded := append(append([]byte{}, ip...), make([]byte, pad)...)
	ct := aeadSeal(s.send, s.ctr, padded, nil)
	out := make([]byte, 16+len(ct))
	out[0] = 4
	binaryPutU32(out[4:], 0) // индекс клиента серверу неизвестен в тесте
	binaryPutU64(out[8:], s.ctr)
	copy(out[16:], ct)
	s.ctr++
	return out
}

// fwEchoReply — эхо-ответ: меняем направление и тип ICMP.
func fwEchoReply(req []byte) []byte {
	if len(req) < 28 {
		return nil
	}
	out := make([]byte, len(req))
	copy(out, req)
	// src ↔ dst
	copy(out[12:16], req[16:20])
	copy(out[16:20], req[12:16])
	ihl := int(req[0]&0x0f) * 4
	out[10], out[11] = 0, 0 // сброс контрольной суммы IP
	binaryPutU16(out[10:], ipv4Checksum(out[:ihl]))
	ic := out[ihl:]
	ic[0] = 0 // echo reply
	ic[2], ic[3] = 0, 0
	binaryPutU16(ic[2:], ipv4Checksum(ic))
	return out
}

func le32(b [4]byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

func binaryPutU16(b []byte, v uint16) { b[0] = byte(v >> 8); b[1] = byte(v) }
func binaryPutU32(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}
func binaryPutU64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}
