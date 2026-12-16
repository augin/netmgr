package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// warpTunnelName — «WARP <код>»: буквы, цифры и точки (для фолбэса
// по адресу), верхний регистр.
func warpTunnelName(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r >= 'А' && r <= 'Я' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "WARP " + b.String()
}

// handleWarpTunnelCreate — создаёт туннель WARP из попадания сканера:
// ключи учётной записи, endpoint узла, MTU 1280. Обфускация — активная
// (junk и сигнатура I1–I5), но заголовки штатные: серверы Cloudflare
// отвергают изменённые (подсказка из awg-manager).
func (s *Server) handleWarpTunnelCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
		Loc      string `json:"loc"` // код дата-центра узла (DME, ARN…)
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	acct, err := warp.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acct == nil {
		writeError(w, http.StatusBadRequest, "зарегистрируйте учётную запись WARP")
		return
	}
	ep := warp.NormalizeEndpoint(req.Endpoint)
	if ep == "" {
		writeError(w, http.StatusBadRequest, "укажите endpoint узла")
		return
	}

	kind := vpn.KindWireGuard
	var amn *vpn.AmneziaParams
	if o := acct.Obfs; o != nil {
		kind = vpn.KindAWG
		amn = &vpn.AmneziaParams{
			Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax,
			H1: 1, H2: 2, H3: 3, H4: 4,
			I1: o.I1, I2: o.I2, I3: o.I3, I4: o.I4, I5: o.I5,
		}
	}

	// Свободное имя warp0, warp1…
	id := ""
	for i := 0; i < 1000; i++ {
		cand := fmt.Sprintf("warp%d", i)
		if _, err := vpn.Read(kind, cand); err != nil {
			id = cand
			break
		}
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "нет свободного имени warpN")
		return
	}
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		writeError(w, http.StatusBadRequest, "некорректный endpoint")
		return
	}
	// Название — по коду дата-центра из trace (WARP FRA, WARP ARN);
	// без него — по стране, затем по адресу.
	name := warpTunnelName(req.Loc)
	if name == "" {
		name = warpTunnelName(host)
	}

	t := &vpn.Tunnel{
		ID:      id,
		Name:    name,
		Address: acct.AddressV4,
		// Table = off: при AllowedIPs 0.0.0.0/0 wg-quick иначе
		// перехватил бы маршрут по умолчанию самого роутера.
		Table:      "off",
		PrivateKey: acct.PrivateKey,
		MTU:        1280,
		Amnezia:    amn,
		Peers: []vpn.Peer{{
			PublicKey:  acct.PeerPublicKey,
			AllowedIPs: "0.0.0.0/0, ::/0",
			Endpoint:   ep,
		}},
	}
	if err := t.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.tunnel.create",
		fmt.Sprintf("%s: endpoint=%s обфускация=%v", id, ep, amn != nil))
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel": t, "kind": kind, "status": vpn.Status(kind, id),
	})
}

// handleWarpTunnelSwap — подмена узла в существующем туннеле: endpoint
// первого пира и активная обфускация учётной записи (junk + I1–I5,
// заголовки штатные). Только здесь обфускация применяется к туннелю —
// подбор и сохранение параметров туннели не меняют. Поднятый туннель
// перенастраивается на лету.
func (s *Server) handleWarpTunnelSwap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string `json:"kind"`
		ID       string `json:"id"`
		Endpoint string `json:"endpoint"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Kind != vpn.KindAWG && req.Kind != vpn.KindWireGuard {
		writeError(w, http.StatusBadRequest, "неизвестный вид туннеля")
		return
	}
	ep := warp.NormalizeEndpoint(req.Endpoint)
	if ep == "" {
		writeError(w, http.StatusBadRequest, "некорректный endpoint")
		return
	}
	acct, err := warp.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t, err := vpn.Read(req.Kind, req.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, "туннель не найден")
		return
	}
	if len(t.Peers) == 0 {
		writeError(w, http.StatusBadRequest, "в туннеле нет пиров")
		return
	}
	t.Peers[0].Endpoint = ep
	// Активная обфускация учётной записи — только в AmneziaWG-туннели.
	obfsApplied := false
	if req.Kind == vpn.KindAWG && acct != nil && acct.Obfs != nil {
		o := acct.Obfs
		t.Amnezia = &vpn.AmneziaParams{
			Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax,
			H1: 1, H2: 2, H3: 3, H4: 4,
			I1: o.I1, I2: o.I2, I3: o.I3, I4: o.I4, I5: o.I5,
		}
		obfsApplied = true
	}
	if err := t.Save(req.Kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyLiveIfUp(req.Kind, req.ID)
	if vpn.Status(req.Kind, req.ID).Up {
		// Рукопожатие ленивое — подталкиваем, чтобы панель сразу
		// показала его после подмены.
		triggerTunnelHandshake(req.ID)
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.tunnel.swap",
		fmt.Sprintf("%s/%s: endpoint=%s обфускация=%v", req.Kind, req.ID, ep, obfsApplied))
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel": t, "kind": req.Kind, "status": vpn.Status(req.Kind, req.ID),
	})
}

// triggerTunnelHandshake подталкивает WireGuard к рукопожатию: шлёт
// маленький UDP-пакет через интерфейс туннеля (SO_BINDTODEVICE) —
// рукопожатие ленивое и без исходящего трафика не начинается, а при
// Table = off роутер сам в туннель ничего не отправляет. Результат не
// важен: handshake обновляется в списке туннелей.
func triggerTunnelHandshake(id string) {
	go func() {
		d := &net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				var opErr error
				if err := c.Control(func(fd uintptr) {
					opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET,
						syscall.SO_BINDTODEVICE, id)
				}); err != nil {
					return err
				}
				return opErr
			},
		}
		conn, err := d.Dial("udp4", "1.1.1.1:53")
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0})
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
	}()
}
