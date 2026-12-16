package warp

// Проверки внутри туннеля после рукопожатия: ICMP-пинг, HTTP trace
// Cloudflare (colo/loc/warp) и TCP-подключение к Telegram. Перенос
// on_established → CS_PING → CS_PROBE из c-core/warpscout.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"
)

// Параметры проверок — значения по умолчанию c-core/warpscout.
const (
	innerPingIP    = "1.1.1.1"
	innerTraceIP   = "104.16.132.229" // cp.cloudflare.com (запасной)
	innerTraceHost = "cp.cloudflare.com"
	innerTGIP      = "149.154.167.50" // Telegram
	innerTGPort    = 443
	innerBufSize   = 4096
)

// innerRetx — интервал повтора (timeout/4, минимум 150 мс — как в c-core).
func innerRetx(timeout time.Duration) time.Duration {
	d := timeout / 4
	if d < 150*time.Millisecond {
		d = 150 * time.Millisecond
	}
	return d
}

// innerResult — результат проверок внутри туннеля.
type innerResult struct {
	PingMs  int64
	Colo    string // код дата-центра Cloudflare (FRA, MOW…)
	Loc     string // страна из trace (RU, DE…)
	Warp    string
	TgOK    bool
	TraceOK bool
}

// ---------- сборка внутренних пакетов ----------

// ipv4Checksum — контрольная сумма (общая свёртка для IP и ICMP).
func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// buildIPv4 — IP-заголовок (DF, TTL 64) с контрольной суммой.
func buildIPv4(src, dst [4]byte, id uint16, proto byte, payload []byte) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(hdr[4:], id)
	hdr[6] = 0x40 // DF
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], src[:])
	copy(hdr[16:20], dst[:])
	binary.BigEndian.PutUint16(hdr[10:], ipv4Checksum(hdr))
	return append(hdr, payload...)
}

// buildICMPEcho — ICMP-эхо-запрос (тип 8).
func buildICMPEcho(src, dst [4]byte, ipID, ident, seq uint16, payload []byte) []byte {
	ic := make([]byte, 8+len(payload))
	ic[0] = 8
	binary.BigEndian.PutUint16(ic[4:], ident)
	binary.BigEndian.PutUint16(ic[6:], seq)
	copy(ic[8:], payload)
	binary.BigEndian.PutUint16(ic[2:], ipv4Checksum(ic))
	return buildIPv4(src, dst, ipID, 1, ic)
}

// Флаги TCP.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

// buildTCP — сегмент TCP с псевдозаголовком и контрольными суммами.
func buildTCP(src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags byte, data []byte) []byte {
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:], sport)
	binary.BigEndian.PutUint16(hdr[2:], dport)
	binary.BigEndian.PutUint32(hdr[4:], seq)
	binary.BigEndian.PutUint32(hdr[8:], ack)
	hdr[12] = 5 << 4 // размер заголовка
	hdr[13] = flags
	binary.BigEndian.PutUint16(hdr[14:], 65535) // окно
	tcp := append(hdr, data...)

	var sum uint32
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(tcp)))
	for _, part := range [][]byte{pseudo, tcp} {
		for i := 0; i+1 < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i:]))
		}
		if len(part)%2 == 1 {
			sum += uint32(part[len(part)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
	return tcp
}

// innerPkt — классифицированный внутренний пакет.
type innerPkt struct {
	proto    byte
	icmpType byte
	icmpID   uint16
	icmpSeq  uint16
	src      [4]byte
	dst      [4]byte
	tcpSport uint16
	tcpDport uint16
	tcpSeq   uint32
	tcpAck   uint32
	tcpFlags byte
	tcpData  []byte
}

// parseInner разбирает внутренний IPv4-пакет.
func parseInner(pkt []byte) (innerPkt, error) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return innerPkt{}, errors.New("не IPv4")
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return innerPkt{}, errors.New("короткий заголовок IP")
	}
	var p innerPkt
	p.proto = pkt[9]
	copy(p.src[:], pkt[12:16])
	copy(p.dst[:], pkt[16:20])
	body := pkt[ihl:]
	switch p.proto {
	case 1: // ICMP
		if len(body) < 8 {
			return innerPkt{}, errors.New("короткий ICMP")
		}
		p.icmpType = body[0]
		p.icmpID = binary.BigEndian.Uint16(body[4:])
		p.icmpSeq = binary.BigEndian.Uint16(body[6:])
	case 6: // TCP
		if len(body) < 20 {
			return innerPkt{}, errors.New("короткий TCP")
		}
		off := int(body[12]>>4) * 4
		if off < 20 || len(body) < off {
			return innerPkt{}, errors.New("короткий заголовок TCP")
		}
		p.tcpSport = binary.BigEndian.Uint16(body[0:])
		p.tcpDport = binary.BigEndian.Uint16(body[2:])
		p.tcpSeq = binary.BigEndian.Uint32(body[4:])
		p.tcpAck = binary.BigEndian.Uint32(body[8:])
		p.tcpFlags = body[13]
		p.tcpData = body[off:]
	}
	return p, nil
}

// readInner читает пакет с сокета и расшифровывает его во внутренний IP.
func readInner(sess *hsSession, conn net.Conn, buf []byte) (innerPkt, error) {
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := conn.Read(buf)
	if err != nil {
		return innerPkt{}, err
	}
	if n < 1 || buf[0] != 4 {
		return innerPkt{}, errors.New("не транспорт")
	}
	plain, err := sess.openTransport(buf[:n])
	if err != nil {
		return innerPkt{}, err
	}
	return parseInner(plain)
}

// ---------- ICMP-пинг ----------

// innerPing — эхо через туннель к innerPingIP; возвращает RTT.
// Без ответа — ошибка (как в c-core: попадание без пинга не считается).
func innerPing(ctx context.Context, sess *hsSession, conn net.Conn,
	src [4]byte, dst [4]byte, timeout time.Duration) (int64, error) {
	ident := uint16(rand.Intn(65536))
	seq := uint16(0)
	ipID := uint16(rand.Intn(65536))
	payload := []byte("netmgr-warp-ping")
	deadline := time.Now().Add(timeout)
	send := func() error {
		pkt := buildICMPEcho(src, dst, ipID, ident, seq, payload)
		_, err := conn.Write(sess.sealTransport(pkt))
		return err
	}
	if err := send(); err != nil {
		return 0, err
	}
	sent := time.Now()
	retx := timeout / 2
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if time.Now().After(deadline) {
			return 0, errors.New("ping: нет ответа")
		}
		pkt, err := readInner(sess, conn, buf)
		if err != nil {
			// Повтор в половине таймаута (как в c-core).
			if time.Since(sent) >= retx {
				sent = time.Now()
				if err := send(); err != nil {
					return 0, err
				}
			}
			continue
		}
		if pkt.proto == 1 && pkt.icmpType == 0 &&
			pkt.icmpID == ident && pkt.src == dst {
			return time.Since(sent).Milliseconds(), nil
		}
	}
}

// ---------- мини-TCP ----------

// tcpFlow — минимальное TCP-соединение внутри туннеля (перенос tcpc
// из main.c): SYN → SYN-ACK → запрос → сбор ответа.
type tcpFlow struct {
	sess   *hsSession
	conn   net.Conn
	src    [4]byte
	dst    [4]byte
	sport  uint16
	dport  uint16
	iss    uint32
	irs    uint32
	sndNxt uint32
	est    bool
	done   bool
	ok     bool // для TG: SYN-ACK получен
	req    []byte
	rbuf   [innerBufSize]byte
	rmark  [innerBufSize]bool
	contig int
	fin    bool
	retxAt time.Time
	ipID   uint16
}

// sendSeg отправляет сегмент через туннель: TCP-сегмент внутри
// IP-заголовка (как pkt_tcp в c-core).
func (f *tcpFlow) sendSeg(flags byte, seq, ack uint32, data []byte) error {
	tcp := buildTCP(f.src, f.dst, f.sport, f.dport, seq, ack, flags, data)
	f.ipID++
	pkt := buildIPv4(f.src, f.dst, f.ipID, 6, tcp)
	_, err := f.conn.Write(f.sess.sealTransport(pkt))
	return err
}

// start отправляет SYN.
func (f *tcpFlow) start() error {
	f.iss = rand.Uint32()
	f.retxAt = time.Now().Add(innerRetx(2 * time.Second))
	return f.sendSeg(tcpSYN, f.iss, 0, nil)
}

// input обрабатывает входящий сегмент.
func (f *tcpFlow) input(p innerPkt) {
	if f.done {
		return
	}
	if p.tcpFlags&tcpRST != 0 {
		f.done = true
		return
	}
	if !f.est {
		if p.tcpFlags&tcpSYN != 0 && p.tcpFlags&tcpACK != 0 && p.tcpAck == f.iss+1 {
			f.irs = p.tcpSeq
			f.sndNxt = f.iss + 1
			f.est = true
			f.retxAt = time.Now().Add(innerRetx(2 * time.Second))
			if f.req != nil {
				// HTTP-запрос сразу после SYN-ACK (как в c-core).
				_ = f.sendSeg(tcpPSH|tcpACK, f.sndNxt, f.irs+1, f.req)
				f.sndNxt += uint32(len(f.req))
			} else {
				f.ok = true // TG: соединение установлено
				f.done = true
				_ = f.sendSeg(tcpRST, f.sndNxt, f.irs+1, nil)
			}
		}
		return
	}
	if p.tcpFlags&tcpSYN != 0 {
		// Повторный SYN-ACK: запрос, вероятно, потерялся.
		if f.req != nil && f.sndNxt == f.iss+1 {
			_ = f.sendSeg(tcpPSH|tcpACK, f.sndNxt, f.irs+1, f.req)
		}
		return
	}
	if len(p.tcpData) > 0 {
		off := int(p.tcpSeq - (f.irs + 1))
		if off >= 0 && off < innerBufSize {
			take := len(p.tcpData)
			if off+take > innerBufSize {
				take = innerBufSize - off
			}
			copy(f.rbuf[off:], p.tcpData[:take])
			for i := 0; i < take; i++ {
				f.rmark[off+i] = true
			}
			for f.contig < innerBufSize && f.rmark[f.contig] {
				f.contig++
			}
		}
	}
	if p.tcpFlags&tcpFIN != 0 {
		f.fin = true
		f.done = true
		_ = f.sendSeg(tcpACK, f.sndNxt, p.tcpSeq+1, nil)
	}
}

// retransmit повторяет SYN или запрос по таймеру.
func (f *tcpFlow) retransmit(now time.Time) {
	if f.done || now.Before(f.retxAt) {
		return
	}
	f.retxAt = now.Add(innerRetx(2 * time.Second))
	if !f.est {
		_ = f.sendSeg(tcpSYN, f.iss, 0, nil)
		return
	}
	if f.req != nil && f.sndNxt == f.iss+1 {
		_ = f.sendSeg(tcpPSH|tcpACK, f.sndNxt, f.irs+1, f.req)
	}
}

// ---------- HTTP trace ----------

// traceRequest — запрос diagnostic-страницы Cloudflare (как в c-core:
// с полем X-Pad для вариативности размера).
func traceRequest(host string) []byte {
	pad := strings.Repeat("a", 320)
	return []byte(fmt.Sprintf(
		"GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: netmgr\r\nX-Pad: %s\r\nConnection: close\r\n\r\n",
		host, pad))
}

// parseTrace разбирает тело cdn-cgi/trace: colo=, loc=, warp=.
// Значения — только [A-Za-z0-9] (как trace_field в c-core).
func parseTrace(body []byte) (colo, loc, warp string) {
	idx := -1
	for i := 0; i+3 < len(body); i++ {
		if body[i] == '\r' && body[i+1] == '\n' && body[i+2] == '\r' && body[i+3] == '\n' {
			idx = i + 4
			break
		}
	}
	if idx < 0 || len(body) < 7 || string(body[:7]) != "HTTP/1." {
		return "", "", ""
	}
	field := func(line string, key string) string {
		v, ok := strings.CutPrefix(line, key)
		if !ok {
			return ""
		}
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return ""
			}
		}
		return v
	}
	for _, ln := range strings.Split(string(body[idx:]), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if v := field(ln, "colo="); v != "" {
			colo = strings.ToUpper(v)
		} else if v := field(ln, "loc="); v != "" {
			loc = strings.ToUpper(v)
		} else if v := field(ln, "warp="); v != "" {
			warp = v
		}
	}
	return colo, loc, warp
}

// ---------- общий драйвер проверок ----------

// innerProbes — пинг (обязателен), затем параллельно trace и Telegram.
// trace — локация из API Cloudflare (cp.cloudflare.com/cdn-cgi/trace).
func innerProbes(ctx context.Context, sess *hsSession, conn net.Conn,
	src [4]byte, cfg probeOpts, buf []byte) (innerResult, error) {
	var res innerResult
	pingDst, err := addr4(innerPingIP)
	if err != nil {
		return res, err
	}
	ping, err := innerPing(ctx, sess, conn, src, pingDst, cfg.timeout)
	if err != nil {
		return res, err
	}
	res.PingMs = ping

	traceDst := cfg.traceIP
	flows := []*tcpFlow{}
	traceFlow := &tcpFlow{
		sess: sess, conn: conn, src: src, dst: traceDst,
		sport: uint16(20000 + rand.Intn(40000)), dport: 80,
		req: traceRequest(cfg.traceHost),
	}
	flows = append(flows, traceFlow)
	var tgFlow *tcpFlow
	if cfg.tg {
		tgDst, err := addr4(innerTGIP)
		if err == nil {
			tgFlow = &tcpFlow{
				sess: sess, conn: conn, src: src, dst: tgDst,
				sport: uint16(20000 + rand.Intn(40000)), dport: innerTGPort,
			}
			flows = append(flows, tgFlow)
		}
	}
	for _, f := range flows {
		if err := f.start(); err != nil {
			return res, nil // пинг уже получен — trace необязателен
		}
	}

	deadline := time.Now().Add(cfg.timeout * 2)
	for {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		allDone := true
		for _, f := range flows {
			if !f.done {
				allDone = false
			}
		}
		if allDone || time.Now().After(deadline) {
			break
		}
		next := deadline
		for _, f := range flows {
			if !f.done && f.retxAt.Before(next) {
				next = f.retxAt
			}
		}
		_ = conn.SetReadDeadline(next)
		n, err := conn.Read(buf)
		if err != nil {
			for _, f := range flows {
				f.retransmit(time.Now())
			}
			continue
		}
		if n < 1 || buf[0] != 4 {
			continue
		}
		plain, err := sess.openTransport(buf[:n])
		if err != nil {
			continue
		}
		pkt, err := parseInner(plain)
		if err != nil || pkt.proto != 6 {
			continue
		}
		for _, f := range flows {
			if pkt.tcpSport == f.dport && f.dst == pkt.src {
				f.input(pkt)
				break
			}
		}
	}

	if traceFlow.contig > 0 {
		colo, loc, warp := parseTrace(traceFlow.rbuf[:traceFlow.contig])
		if colo != "" {
			res.Colo, res.Loc, res.Warp = colo, loc, warp
			res.TraceOK = true
		}
	}
	if tgFlow != nil {
		res.TgOK = tgFlow.ok
	}
	return res, nil
}

// addr4 — IPv4-адрес по строке (для констант проверок).
func addr4(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return out, fmt.Errorf("некорректный адрес %s", s)
	}
	copy(out[:], ip)
	return out, nil
}

// resolveTraceIP — адрес cp.cloudflare.com для trace; при сбое DNS —
// константа из c-core (104.16.132.229).
func resolveTraceIP() [4]byte {
	var out [4]byte
	if ips, err := net.LookupIP(innerTraceHost); err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				copy(out[:], v4)
				return out
			}
		}
	}
	out, _ = addr4(innerTraceIP)
	return out
}
