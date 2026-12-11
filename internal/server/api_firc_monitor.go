package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"time"

	"netmgr/internal/sysctlx"
)

// Метка потока группы firc: 0x40NN0000, где NN — номер группы. Маска
// повторяет правило MARK демона (--set-xmark …/0x40ff0000).
const fircMarkMask = 0x40ff0000

// fircGroupMark — метка группы из её записи.
func fircGroupMark(group map[string]any) uint32 {
	switch m := group["mark"].(type) {
	case float64:
		return uint32(m)
	case int:
		return uint32(m)
	}
	return 0
}

// fircGroupField — строковое поле записи группы.
func fircGroupField(group map[string]any, key string) string {
	s, _ := group[key].(string)
	return s
}

// monSource — соединения одного источника (клиента) через группу.
type monSource struct {
	IP       string `json:"ip"`
	Conns    int    `json:"conns"`
	BytesIn  uint64 `json:"bytesIn"`
	BytesOut uint64 `json:"bytesOut"`
}

// monGroup — соединения и трафик одной группы firc.
type monGroup struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Interface string      `json:"interface"`
	Active    string      `json:"active"`
	Live      bool        `json:"live"`
	Conns     int         `json:"conns"`
	BytesIn   uint64      `json:"bytesIn"`
	BytesOut  uint64      `json:"bytesOut"`
	Sources   []monSource `json:"sources"`
}

// handleFircMonitor — снимок потоков conntrack по группам firc: сколько
// соединений и трафика идёт через каждую группу и от каких клиентов.
func (s *Server) handleFircMonitor(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	groups, err := s.fircClient.Groups()
	if err != nil {
		fircFail(w, err)
		return
	}
	flows, err := s.monitorSnapshot()
	out := map[string]any{"at": time.Now().Unix(), "ok": err == nil, "counters": false}
	if acct, aerr := sysctlx.ConntrackAcct(); aerr == nil {
		out["counters"] = acct
	}
	if err != nil {
		out["error"] = err.Error()
		writeJSON(w, http.StatusOK, out)
		return
	}

	mon := make([]monGroup, 0, len(groups))
	byMark := map[uint32]*monGroup{}
	for _, g := range groups {
		item := monGroup{
			ID:        fircGroupField(g, "id"),
			Name:      fircGroupField(g, "name"),
			Interface: fircGroupField(g, "interface"),
			Active:    fircGroupField(g, "active"),
			Live:      g["live"] == true,
		}
		if item.Active == "" {
			item.Active = item.Interface
		}
		mon = append(mon, item)
		if mark := fircGroupMark(g); mark != 0 {
			byMark[mark&fircMarkMask] = &mon[len(mon)-1]
		}
	}

	total := 0
	var bytesIn, bytesOut uint64
	for _, f := range flows {
		item := byMark[f.Mark&fircMarkMask]
		if item == nil {
			continue
		}
		item.Conns++
		item.BytesIn += f.BytesIn
		item.BytesOut += f.BytesOut
		src := item.source(f.Src)
		src.Conns++
		src.BytesIn += f.BytesIn
		src.BytesOut += f.BytesOut
		total++
		bytesIn += f.BytesIn
		bytesOut += f.BytesOut
	}

	out["total"] = total
	out["bytesIn"] = bytesIn
	out["bytesOut"] = bytesOut
	out["groups"] = mon
	writeJSON(w, http.StatusOK, out)
}

// source возвращает строку источника с данным IP в группе, добавляя её.
func (g *monGroup) source(ip string) *monSource {
	for i := range g.Sources {
		if g.Sources[i].IP == ip {
			return &g.Sources[i]
		}
	}
	g.Sources = append(g.Sources, monSource{IP: ip})
	return &g.Sources[len(g.Sources)-1]
}

// handleFircDNSStats — счётчики DNS-запросов за сутки (из firc).
func (s *Server) handleFircDNSStats(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	query := r.URL.Query()
	for _, key := range []string{"offset", "limit"} {
		if v := query.Get(key); v != "" {
			if n := atoiSafe(v); n < 0 || (key == "limit" && n > 500) || (key == "offset" && n > 500) {
				writeError(w, http.StatusBadRequest, "Некорректный параметр "+key)
				return
			}
		}
	}
	out, err := s.fircClient.DNSStats(query)
	if err != nil {
		fircFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// atoiSafe переводит число, не ругаясь на мусор.
func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// handleFircCheck — какой маршрут выбрал firc для домена: запрос идёт
// через DNS-прокси демона, а решение читается из его журнала.
func (s *Server) handleFircCheck(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := normalizeDomain(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Укажите домен, например youtube.com")
		return
	}
	rcode, err := s.fircResolve(name)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DNS-прокси firc не ответил: "+err.Error())
		return
	}
	out := map[string]any{"name": name, "rcode": rcode, "at": time.Now().Unix()}

	// Решение демона — последнее событие журнала по этому домену.
	if doc, err := s.fircClient.Events(0); err == nil {
		if events, _ := doc["events"].([]any); len(events) > 0 {
			for i := len(events) - 1; i >= 0; i-- {
				e, _ := events[i].(map[string]any)
				if e["kind"] != "dns" {
					continue
				}
				if normalizeDomain(fmt.Sprint(e["name"])) != name {
					continue
				}
				out["decision"] = e["decision"]
				out["fake"] = e["fake"]
				out["reals"] = e["reals"]
				if g, ok := e["group"].(map[string]any); ok {
					out["group"] = g
				}
				break
			}
		}
	}

	// Интерфейс группы — чтобы показать маршрут целиком.
	if g, ok := out["group"].(map[string]any); ok {
		if groups, err := s.fircClient.Groups(); err == nil {
			for _, item := range groups {
				if fircGroupField(item, "id") == fmt.Sprint(g["id"]) {
					out["interface"] = fircGroupField(item, "active")
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// normalizeDomain приводит домен к виду «example.com».
func normalizeDomain(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 {
		return ""
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '*' {
			continue
		}
		return ""
	}
	return name
}

// fircResolveDefault отправляет DNS-запрос A через DNS-прокси firc и
// возвращает код ответа. Сам ответ не разбирается: решение демона
// видно в его журнале.
func fircResolveDefault(name string) (int, error) {
	packet := dnsQueryA(name)
	conn, err := net.DialTimeout("udp", "127.0.0.1:3553", 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, errors.New("слишком короткий ответ")
	}
	return int(binary.BigEndian.Uint16(buf[2:4]) & 0xf), nil
}

// dnsQueryA собирает DNS-запрос A для домена.
func dnsQueryA(name string) []byte {
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], uint16(rand.Intn(1<<16)))
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // рекурсия
	binary.BigEndian.PutUint16(packet[4:6], 1)      // один вопрос
	for _, label := range strings.Split(name, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0)
	packet = append(packet, 0, 1, 0, 1) // A, IN
	return packet
}
