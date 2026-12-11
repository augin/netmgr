package conntrack

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
)

// nla собирает атрибут netlink: заголовок + данные с выравниванием.
func nla(typ uint16, data []byte) []byte {
	l := nlaHdrLen + len(data)
	out := make([]byte, nlaAlign(l))
	binary.LittleEndian.PutUint16(out[0:], uint16(l))
	binary.LittleEndian.PutUint16(out[2:], typ)
	copy(out[nlaHdrLen:], data)
	return out
}

func be32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func be64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestParseFlowFromNetlink(t *testing.T) {
	tuple := nla(ctaTupleIP, concat(
		nla(ctaIPv4Src, net.ParseIP("10.1.0.3").To4()),
		nla(ctaIPv4Dst, net.ParseIP("198.18.1.1").To4()),
	)) // + порты
	proto := nla(ctaTupleProto, concat(
		nla(ctaProtoNum, []byte{6}),
		nla(ctaProtoSrcPort, []byte{0x30, 0x39}), // 12345
		nla(ctaProtoDstPort, []byte{0x01, 0xbb}), // 443
	))
	orig := nla(ctaTupleOrig, concat(tuple, proto))
	counters := concat(nla(ctaCountersOrig, nla(ctaCountersBytes, be64(2048))),
		nla(ctaCountersReply, nla(ctaCountersBytes, be64(3072))))
	attrs := concat(orig, nla(ctaMark, be32(0x40010000)), counters)

	f, ok := parseFlow(attrs)
	if !ok {
		t.Fatal("поток не разобран")
	}
	if f.Src != "10.1.0.3" || f.Dst != "198.18.1.1" {
		t.Errorf("адреса: %s -> %s", f.Src, f.Dst)
	}
	if f.Proto != 6 || f.Sport != 12345 || f.Dport != 443 {
		t.Errorf("транспорт: proto=%d %d->%d", f.Proto, f.Sport, f.Dport)
	}
	if f.Mark != 0x40010000 {
		t.Errorf("метка: %#x", f.Mark)
	}
	if f.BytesOut != 2048 || f.BytesIn != 3072 {
		t.Errorf("байты: ↑%d ↓%d", f.BytesOut, f.BytesIn)
	}
}

func TestParseFlowIgnoresEmpty(t *testing.T) {
	if _, ok := parseFlow(nil); ok {
		t.Error("пустые атрибуты не должны давать поток")
	}
}

func TestParseProcLine(t *testing.T) {
	line := "ipv4 2 tcp 6 431997 ESTABLISHED src=10.1.0.3 dst=198.18.1.1 sport=52606 dport=443 " +
		"src=198.18.1.1 dst=10.1.0.3 sport=443 dport=52606 [ASSURED] mark=1073807360 zone=0 use=2"
	f, ok := parseProcLine(line)
	if !ok {
		t.Fatal("строка не разобрана")
	}
	if f.Src != "10.1.0.3" || f.Dst != "198.18.1.1" || f.Sport != 52606 || f.Dport != 443 {
		t.Errorf("поток: %+v", f)
	}
	if f.Proto != syscall.IPPROTO_TCP {
		t.Errorf("протокол: %d", f.Proto)
	}
	if f.Mark != 1073807360 {
		t.Errorf("метка: %d", f.Mark)
	}
	if _, ok := parseProcLine("мусор"); ok {
		t.Error("мусор не должен давать поток")
	}
}

// TestSnapshotSmoke читает живой conntrack: только чтение, без изменений.
func TestSnapshotSmoke(t *testing.T) {
	flows, err := Snapshot()
	if err != nil {
		t.Skipf("conntrack недоступен: %v", err)
	}
	t.Logf("потоков в снимке: %d", len(flows))
	for _, f := range flows {
		if f.Src == "" {
			t.Errorf("поток без источника: %+v", f)
		}
	}
}
