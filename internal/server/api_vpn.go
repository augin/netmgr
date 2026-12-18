package server

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/netif"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// vpnStandardRe — стандартные имена интерфейсов туннелей (wg0, awg1):
// скрываются даже если конфигурация уже удалена.
var vpnStandardRe = regexp.MustCompile(`^(wg|awg)[0-9]+$`)

// vpnInterfaceNames возвращает отсортированный список имён интерфейсов
// VPN-туннелей: по конфигурациям WireGuard/AmneziaWG плюс стандартные
// имена вида wg0. Такие интерфейсы настраиваются на вкладке VPN и не
// должны засорять общий список интерфейсов.
func vpnInterfaceNames(ifaces []netif.Interface) []string {
	names := make(map[string]bool)
	for _, e := range vpn.ListAll() {
		names[e.Tunnel.ID] = true
	}
	for _, iface := range ifaces {
		if vpnStandardRe.MatchString(iface.Name) {
			names[iface.Name] = true
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// vpnKind проверяет тип туннеля из пути запроса.
func vpnKind(r *http.Request) (string, bool) {
	kind := r.PathValue("kind")
	if kind != vpn.KindWireGuard && kind != vpn.KindAWG {
		return "", false
	}
	return kind, true
}

func vpnKindName(kind string) string {
	if kind == vpn.KindAWG {
		return "AWG"
	}
	return "WireGuard"
}

// handleVPNList возвращает туннели с их состоянием.
func (s *Server) handleVPNList(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	available, message := vpn.Available(kind)
	tunnels, err := vpn.List(kind)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	items := make([]map[string]any, 0, len(tunnels))
	for i := range tunnels {
		items = append(items, map[string]any{
			"tunnel":      tunnels[i],
			"status":      vpn.Status(kind, tunnels[i].ID),
			"boot":        vpn.EnabledAtBoot(kind, tunnels[i].ID),
			"awg_version": tunnels[i].AWGVersion(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":      kind,
		"available": available,
		"message":   message,
		"tunnels":   items,
	})
}

// handleVPNParse разбирает конфигурацию туннеля из загруженного файла
// (импорт в формате wg-quick) и возвращает её для проверки перед сохранением.
func (s *Server) handleVPNParse(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "файл пуст")
		return
	}
	tun, err := vpn.Parse(req.Text)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if tun.PublicKey == "" && tun.PrivateKey != "" {
		tun.PublicKey, _ = vpn.PublicFromPrivate(tun.PrivateKey)
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.import",
		fmt.Sprintf("%s: %s (%d пиров)", vpnKindName(kind), tun.Name, len(tun.Peers)))
	writeJSON(w, http.StatusOK, map[string]any{"tunnel": tun})
}

// handleVPNCreate создаёт туннель.
func (s *Server) handleVPNCreate(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	var tun vpn.Tunnel
	if err := decodeJSON(r, &tun); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := tun.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.create",
		fmt.Sprintf("%s: %s (%s)", vpnKindName(kind), tun.ID, tun.Name))
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel": tun,
		"status": vpn.Status(kind, tun.ID),
	})
}

// handleVPNUpdate изменяет туннель.
func (s *Server) handleVPNUpdate(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	id := r.PathValue("id")
	var tun vpn.Tunnel
	if err := decodeJSON(r, &tun); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tun.ID = id
	if err := tun.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.update",
		fmt.Sprintf("%s: %s (%s)", vpnKindName(kind), tun.ID, tun.Name))
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel": tun,
		"status": vpn.Status(kind, tun.ID),
	})
}

// handleVPNDelete удаляет туннель.
func (s *Server) handleVPNDelete(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	id := r.PathValue("id")
	deletedTun, _ := vpn.Read(kind, id)
	// Сначала опускаем туннель, если он поднят.
	_, _ = vpn.Down(kind, id)
	if err := vpn.Delete(kind, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Удалённый туннель ProtonVPN: убираем host-маршрут к его серверу.
	if deletedTun != nil && len(deletedTun.Peers) > 0 {
		if a, _ := warp.LoadProton(); a != nil && a.Secrets.PrivateKey == deletedTun.PrivateKey && a.ViaIface != "" {
			warp.ClearProtonRoute(a.ViaIface, deletedTun.Peers[0].Endpoint)
			a.ViaIface = ""
			_ = warp.SaveProton(a)
		}
	}
	// Метаданные сервера VPN (если конфиг был сервером) — убираем
	// и пересчитываем NAT-подсети.
	key := config.VPNServerKey(kind, id)
	if _, ok := s.cfg.VPNServers[key]; ok {
		delete(s.cfg.VPNServers, key)
		if err := s.saveConfig(); err != nil {
			s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.delete.failed", err.Error())
			writeError(w, http.StatusInternalServerError,
				"сервер удалён, но метаданные не сохранены: "+err.Error())
			return
		}
		if err := s.SyncVPNAccess(); err != nil {
			s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.delete.failed", err.Error())
			writeError(w, http.StatusInternalServerError,
				"сервер удалён, но правила доступа не обновлены: "+err.Error())
			return
		}
	}
	if err := s.SyncVPNServerRules(); err != nil {
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.delete.failed", err.Error())
		writeError(w, http.StatusInternalServerError,
			"туннель удалён, но правило файрвола не обновлено: "+err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.delete",
		fmt.Sprintf("%s: %s", vpnKindName(kind), id))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleVPNUp поднимает туннель.
func (s *Server) handleVPNUp(w http.ResponseWriter, r *http.Request) {
	s.vpnSetState(w, r, true)
}

// handleVPNDown опускает туннель.
func (s *Server) handleVPNDown(w http.ResponseWriter, r *http.Request) {
	s.vpnSetState(w, r, false)
}

func (s *Server) vpnSetState(w http.ResponseWriter, r *http.Request, up bool) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	id := r.PathValue("id")
	var (
		out string
		err error
	)
	action := "vpn.down"
	if up {
		out, err = vpn.Up(kind, id)
		action = "vpn.up"
	} else {
		out, err = vpn.Down(kind, id)
	}
	if err != nil {
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), action+".failed",
			fmt.Sprintf("%s: %s: %v", vpnKindName(kind), id, err))
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.SyncVPNAccess(); err != nil {
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), action+".failed", err.Error())
		writeError(w, http.StatusInternalServerError,
			"состояние изменено, но правила доступа не обновлены: "+err.Error())
		return
	}
	if err := s.SyncVPNServerRules(); err != nil {
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), action+".failed", err.Error())
		writeError(w, http.StatusInternalServerError,
			"состояние изменено, но правило файрвола не обновлено: "+err.Error())
		return
	}
	if up {
		// Рукопожатие ленивое: подталкиваем трафиком через интерфейс,
		// чтобы панель сразу показала его после включения.
		triggerTunnelHandshake(id)
		// Если это внешний WARP для ProtonVPN — вернуть маршрут к серверу Proton.
		s.reapplyProtonRoute()
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), action,
		fmt.Sprintf("%s: %s", vpnKindName(kind), id))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"output": strings.TrimSpace(out),
		"status": vpn.Status(kind, id),
		"boot":   vpn.EnabledAtBoot(kind, id),
	})
}

// handleVPNKeygen генерирует ключи WireGuard/AWG.
func (s *Server) handleVPNKeygen(w http.ResponseWriter, r *http.Request) {
	if _, ok := vpnKind(r); !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	private, public, err := vpn.GenerateKeypair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	psk, err := vpn.GeneratePresharedKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"private_key":   private,
		"public_key":    public,
		"preshared_key": psk,
	})
}

// handleVPNConnectivity — проверка связи через интерфейс туннеля:
// HTTP-проба к cp.cloudflare.com/generate_204 (как в awg-manager),
// возвращает задержку; трафик пробы поднимает рукопожатие WireGuard.
func (s *Server) handleVPNConnectivity(w http.ResponseWriter, r *http.Request) {
	kind, ok := vpnKind(r)
	if !ok {
		writeError(w, http.StatusNotFound, "неизвестный тип туннеля")
		return
	}
	id := r.PathValue("id")
	if !ifaceSafe(id) {
		writeError(w, http.StatusBadRequest, "недопустимое имя интерфейса")
		return
	}
	if !vpn.Status(kind, id).Up {
		writeJSON(w, http.StatusOK, map[string]any{
			"connected": false, "reason": "tunnel_not_running",
		})
		return
	}
	res := vpn.CheckConnectivity(r.Context(), id)
	writeJSON(w, http.StatusOK, res)
}

// ifaceSafe — имя интерфейса безопасно для пути/команды.
func ifaceSafe(id string) bool {
	if id == "" || len(id) > 15 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
