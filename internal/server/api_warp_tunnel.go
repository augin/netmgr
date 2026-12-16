package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// syncWarpTunnels применяет активную обфускацию к туннелям WARP,
// созданным панелью (распознаются по совпадению приватного ключа
// с учётной записью): чип показывает именно то, что применяется.
// Поднимающиеся туннели перенастраиваются на лету.
func (s *Server) syncWarpTunnels(acct *warp.Account) (int, error) {
	if acct == nil || acct.Obfs == nil {
		return 0, nil
	}
	o := acct.Obfs
	amn := &vpn.AmneziaParams{
		Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax,
		H1: 1, H2: 2, H3: 3, H4: 4,
		I1: o.I1, I2: o.I2, I3: o.I3, I4: o.I4, I5: o.I5,
	}
	updated := 0
	// Обфускация живёт только в конфигах AmneziaWG: туннели WireGuard
	// (созданные, когда обфускации не было) перенастроить так нельзя.
	tunnels, err := vpn.List(vpn.KindAWG)
	if err != nil {
		return 0, err
	}
	for i := range tunnels {
		t := &tunnels[i]
		if t.PrivateKey != acct.PrivateKey {
			continue // не наш WARP-туннель
		}
		t.Amnezia = amn
		if err := t.Save(vpn.KindAWG); err != nil {
			return updated, err
		}
		updated++
		s.applyLiveIfUp(vpn.KindAWG, t.ID)
	}
	return updated, nil
}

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
