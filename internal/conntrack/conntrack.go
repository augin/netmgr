// Package conntrack — снимок потоков conntrack для мониторинга маршрутизации.
//
// Потоки читаются из ядра по netlink (NETLINK_NETFILTER), без внешних
// утилит: у каждого потока есть метка и счётчики байт в обе стороны.
// Метку 0x40NN0000, которую firc ставит на потоки групп, панель
// использует, чтобы отнести поток к группе маршрутизации.
//
// Если netlink недоступен, снимок собирается из /proc/net/nf_conntrack:
// те же потоки и метки, но без счётчиков байт.
package conntrack

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Flow — один поток conntrack.
type Flow struct {
	// Src, Dst — адреса исходного направления (от клиента).
	Src, Dst string
	// Proto — номер протокола IP (6 — TCP, 17 — UDP).
	Proto uint8
	// Sport, Dport — порты исходного направления.
	Sport, Dport uint16
	// Mark — метка conntrack (у потоков групп firc — 0x40NN0000).
	Mark uint32
	// BytesOut — байты исходного направления (выгрузка клиента, ↑).
	BytesOut uint64
	// BytesIn — байты ответного направления (загрузка клиента, ↓).
	BytesIn uint64
}

// Поля netlink: /usr/include/linux/netfilter/nfnetlink_conntrack.h.
const (
	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3

	// Счётчики внутри CTA_COUNTERS_*: первым ядро кладёт пакеты,
	// вторым — байты (проверено на живом потоке).
	ctaCountersPackets = 1
	ctaCountersBytes   = 2

	nfnetlinkV0        = 0
	nfsubsysCtNetlink  = 1
	ipctnlMsgCtGet     = 1
	nlmsgHdrLen        = 16
	nfgenmsgLen        = 4
	nlmsgDone          = 3
	nlmsgError         = 2
	nlaTypeMask        = 0x3fff
	nlaHdrLen          = 4
	protoNumUnknown    = 0
	netlinkRecvTimeout = 5 * time.Second
)

// Snapshot — все потоки, которые ядро сейчас держит.
func Snapshot() ([]Flow, error) {
	flows, err := snapshotNetlink()
	if err == nil {
		return flows, nil
	}
	// Ядро без модуля conntrack или netlink закрыт — читаем procfs.
	proc, perr := snapshotProc()
	if perr != nil {
		return nil, err
	}
	return proc, nil
}

// snapshotNetlink запрашивает у ядра дамп потоков по netlink.
func snapshotNetlink() ([]Flow, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Sec: 5}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	// Запрос дампа: nlmsghdr + nfgenmsg семейства AF_UNSPEC (оба семейства).
	req := make([]byte, nlmsgHdrLen+nfgenmsgLen)
	binary.LittleEndian.PutUint32(req[0:], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:], nfsubsysCtNetlink<<8|ipctnlMsgCtGet)
	binary.LittleEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(req[8:], 1) // seq
	req[nlmsgHdrLen] = syscall.AF_UNSPEC
	req[nlmsgHdrLen+1] = nfnetlinkV0
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	var flows []Flow
	buf := make([]byte, 1<<16)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		rest := buf[:n]
		end := false
		for len(rest) >= nlmsgHdrLen {
			msgLen := int(binary.LittleEndian.Uint32(rest[0:]))
			msgType := binary.LittleEndian.Uint16(rest[4:])
			if msgLen < nlmsgHdrLen || msgLen > len(rest) {
				return nil, errors.New("conntrack: сбитая длина сообщения netlink")
			}
			payload := rest[nlmsgHdrLen:msgLen]
			switch msgType {
			case nlmsgDone:
				end = true
			case nlmsgError:
				return nil, errors.New("conntrack: ядро отклонило запрос")
			default:
				if len(payload) >= nfgenmsgLen {
					if f, ok := parseFlow(payload[nfgenmsgLen:]); ok {
						flows = append(flows, f)
					}
				}
			}
			rest = rest[nlaAlign(msgLen):]
		}
		if end {
			return flows, nil
		}
	}
}

// parseFlow разбирает атрибуты одного потока.
func parseFlow(attrs []byte) (Flow, bool) {
	var f Flow
	var src, dst string
	seen := false
	for _, a := range splitAttrs(attrs) {
		switch a.typ {
		case ctaTupleOrig:
			src, dst, f.Proto, f.Sport, f.Dport = parseTuple(a.data)
			seen = true
		case ctaMark:
			if len(a.data) >= 4 {
				f.Mark = binary.BigEndian.Uint32(a.data)
			}
		case ctaCountersOrig:
			f.BytesOut = parseBytes(a.data)
		case ctaCountersReply:
			f.BytesIn = parseBytes(a.data)
		}
	}
	if !seen {
		return f, false
	}
	f.Src, f.Dst = src, dst
	return f, true
}

// attr — один атрибут netlink.
type attr struct {
	typ  uint16
	data []byte
}

// splitAttrs разбирает ленту атрибутов netlink.
func splitAttrs(b []byte) []attr {
	var out []attr
	for len(b) >= nlaHdrLen {
		l := int(binary.LittleEndian.Uint16(b[0:]))
		typ := binary.LittleEndian.Uint16(b[2:]) & nlaTypeMask
		if l < nlaHdrLen || l > len(b) {
			break
		}
		out = append(out, attr{typ: typ, data: b[nlaHdrLen:l]})
		b = b[nlaAlign(l):]
	}
	return out
}

// nlaAlign выравнивает длину атрибута по 4 байтам, как в ядре.
func nlaAlign(l int) int { return (l + 3) &^ 3 }

// parseTuple разбирает CTA_TUPLE_*: адреса, протокол и порты.
func parseTuple(b []byte) (src, dst string, proto uint8, sport, dport uint16) {
	for _, a := range splitAttrs(b) {
		switch a.typ {
		case ctaTupleIP:
			for _, ipa := range splitAttrs(a.data) {
				switch ipa.typ {
				case ctaIPv4Src, ctaIPv6Src:
					src = net.IP(ipa.data).String()
				case ctaIPv4Dst, ctaIPv6Dst:
					dst = net.IP(ipa.data).String()
				}
			}
		case ctaTupleProto:
			for _, pa := range splitAttrs(a.data) {
				switch pa.typ {
				case ctaProtoNum:
					if len(pa.data) >= 1 {
						proto = pa.data[0]
					}
				case ctaProtoSrcPort:
					if len(pa.data) >= 2 {
						sport = binary.BigEndian.Uint16(pa.data)
					}
				case ctaProtoDstPort:
					if len(pa.data) >= 2 {
						dport = binary.BigEndian.Uint16(pa.data)
					}
				}
			}
		}
	}
	return src, dst, proto, sport, dport
}

// parseBytes вытаскивает счётчик CTA_COUNTERS_*: байты — первое поле.
func parseBytes(b []byte) uint64 {
	for _, a := range splitAttrs(b) {
		if a.typ == ctaCountersBytes && len(a.data) >= 8 {
			return binary.BigEndian.Uint64(a.data)
		}
	}
	return 0
}

// snapshotProc читает /proc/net/nf_conntrack: потоки и метки, но без
// счётчиков байт.
func snapshotProc() ([]Flow, error) {
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var flows []Flow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if flow, ok := parseProcLine(sc.Text()); ok {
			flows = append(flows, flow)
		}
	}
	return flows, sc.Err()
}

// parseProcLine разбирает строку вида
// «ipv4 2 tcp 6 100 ESTABLISHED src=1.2.3.4 dst=5.6.7.8 sport=1 dport=2 … mark=1073807360 …».
func parseProcLine(line string) (Flow, bool) {
	var f Flow
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return f, false
	}
	for _, field := range fields {
		key, value, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		switch key {
		case "src":
			if f.Src == "" {
				f.Src = value
			}
		case "dst":
			if f.Dst == "" {
				f.Dst = value
			}
		case "sport":
			if f.Sport == 0 {
				sport, _ := strconv.ParseUint(value, 10, 16)
				f.Sport = uint16(sport)
			}
		case "dport":
			if f.Dport == 0 {
				dport, _ := strconv.ParseUint(value, 10, 16)
				f.Dport = uint16(dport)
			}
		case "mark":
			mark, _ := strconv.ParseUint(value, 10, 32)
			f.Mark = uint32(mark)
		}
	}
	for _, field := range fields {
		switch field {
		case "tcp":
			f.Proto = syscall.IPPROTO_TCP
		case "udp":
			f.Proto = syscall.IPPROTO_UDP
		}
		if f.Proto != protoNumUnknown {
			break
		}
	}
	return f, f.Src != ""
}
