package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// protonAccountView — публичное представление учётной записи ProtonVPN
// (ключи, seed и токены в API не отдаются).
type protonAccountView struct {
	Source      string              `json:"source"`
	PublicKey   string              `json:"public_key"`
	CertExpires string              `json:"cert_expires,omitempty"`
	CertRefresh string              `json:"cert_refresh,omitempty"`
	Servers     []warp.ProtonServer `json:"servers"`
	ServersAt   string              `json:"servers_at,omitempty"`
}

func protonView(a *warp.ProtonAccount) *protonAccountView {
	if a == nil {
		return nil
	}
	v := &protonAccountView{
		Source:    a.Source,
		PublicKey: a.PublicKey,
		Servers:   a.Servers,
	}
	if v.Servers == nil {
		v.Servers = []warp.ProtonServer{}
	}
	if !a.CertExpires.IsZero() {
		v.CertExpires = a.CertExpires.Format("2006-01-02")
	}
	if !a.CertRefresh.IsZero() {
		v.CertRefresh = a.CertRefresh.Format("2006-01-02")
	}
	if !a.ServersAt.IsZero() {
		v.ServersAt = a.ServersAt.Format("2006-01-02")
	}
	return v
}

// protonTunnelView — туннель, работающий на ключе ProtonVPN.
type protonTunnelView struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Up       bool   `json:"up"`
	ViaIface string `json:"via_iface,omitempty"`
}

type protonWarpIfaceView struct {
	Name  string `json:"name"`
	Label string `json:"label,omitempty"`
	Up    bool   `json:"up"`
}

// protonTunnel ищет туннель, использующий ключ учётной записи Proton.
func (s *Server) protonTunnel(a *warp.ProtonAccount) (*vpn.Tunnel, string) {
	if a == nil || a.Secrets.PrivateKey == "" {
		return nil, ""
	}
	for _, e := range vpn.ListAll() {
		if e.Tunnel.PrivateKey == a.Secrets.PrivateKey {
			return &e.Tunnel, e.Kind
		}
	}
	return nil, ""
}

// protonWarpIfaces — WARP-туннели, через которые можно пускать Proton.
func (s *Server) protonWarpIfaces() []protonWarpIfaceView {
	out := []protonWarpIfaceView{}
	for _, t := range s.warpAPTargets() {
		if t.IsProton {
			continue
		}
		out = append(out, protonWarpIfaceView{Name: t.ID, Label: t.Name, Up: t.Up})
	}
	return out
}

func (s *Server) protonResponse(a *warp.ProtonAccount) map[string]any {
	resp := map[string]any{
		"account":     protonView(a),
		"tunnel":      nil,
		"warp_ifaces": s.protonWarpIfaces(),
	}
	if a != nil {
		if t, kind := s.protonTunnel(a); t != nil {
			ep := ""
			if len(t.Peers) > 0 {
				ep = t.Peers[0].Endpoint
			}
			resp["tunnel"] = protonTunnelView{
				Kind: kind, ID: t.ID, Name: t.Name, Endpoint: ep,
				Up: vpn.Status(kind, t.ID).Up, ViaIface: a.ViaIface,
			}
		}
	}
	return resp
}

// handleProtonGet — состояние ProtonVPN.
func (s *Server) handleProtonGet(w http.ResponseWriter, r *http.Request) {
	a, err := warp.LoadProton()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.protonResponse(a))
}

// handleProtonConnect — подключение Free через сторонний сервис.
func (s *Server) handleProtonConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AcceptThirdParty bool   `json:"accept_third_party"`
		Ifname           string `json:"ifname"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := warp.ProtonConnect(r.Context(), warp.ProtonConnectRequest{
		Ifname: strings.TrimSpace(req.Ifname), AcceptThirdParty: req.AcceptThirdParty,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.connect",
		fmt.Sprintf("Free, серверов: %d", len(a.Servers)))
	writeJSON(w, http.StatusOK, s.protonResponse(a))
}

// handleProtonImport — импорт своих конфигов ProtonVPN.
func (s *Server) handleProtonImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confs []string `json:"confs"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := warp.ProtonImport(r.Context(), req.Confs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.import",
		fmt.Sprintf("своих конфигов: %d, серверов: %d", len(req.Confs), len(a.Servers)))
	writeJSON(w, http.StatusOK, s.protonResponse(a))
}

// handleProtonRefresh — обновление серверов и сертификата Free.
func (s *Server) handleProtonRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ifname string `json:"ifname"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := warp.ProtonRefresh(r.Context(), strings.TrimSpace(req.Ifname))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.refresh",
		fmt.Sprintf("серверов: %d", len(a.Servers)))
	writeJSON(w, http.StatusOK, s.protonResponse(a))
}

// handleProtonPing — ICMP-пинг серверов ProtonVPN через маршрут.
func (s *Server) handleProtonPing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ifname string `json:"ifname"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := warp.ProtonPing(r.Context(), strings.TrimSpace(req.Ifname))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.ping",
		fmt.Sprintf("серверов: %d", len(a.Servers)))
	writeJSON(w, http.StatusOK, s.protonResponse(a))
}

// handleProtonDelete — удаление учётной записи ProtonVPN.
func (s *Server) handleProtonDelete(w http.ResponseWriter, r *http.Request) {
	if err := warp.ProtonDelete(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.delete", "учётная запись удалена")
	writeJSON(w, http.StatusOK, s.protonResponse(nil))
}

// protonTunnelObfs — активная обфускация WARP (или умолчания) для нового
// туннеля Proton: заголовки штатные, junk и сигнатура как в awg-manager.
func protonTunnelObfs() *vpn.AmneziaParams {
	obfs := warp.DefaultObfs()
	if wa, err := warp.Load(); err == nil && wa != nil && wa.Obfs != nil {
		obfs = wa.Obfs
	}
	return &vpn.AmneziaParams{
		Jc: obfs.Jc, Jmin: obfs.Jmin, Jmax: obfs.Jmax,
		H1: 1, H2: 2, H3: 3, H4: 4,
		I1: obfs.I1, I2: obfs.I2, I3: obfs.I3, I4: obfs.I4, I5: obfs.I5,
	}
}

func protonTunnelID() string {
	for i := 0; i < 1000; i++ {
		id := fmt.Sprintf("proton%d", i)
		if _, err := vpn.Read(vpn.KindAWG, id); err != nil {
			return id
		}
	}
	return ""
}

func newProtonAPProfileID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "p-" + hex.EncodeToString(b[:])
}

// handleProtonTunnel — создание туннеля ProtonVPN на выбранном сервере или
// переключение уже существующего туннеля на другой сервер.
func (s *Server) handleProtonTunnel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint        string  `json:"endpoint"`
		ViaIface        *string `json:"via_iface"`
		EnableAutopilot bool    `json:"enable_autopilot"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := warp.LoadProton()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a == nil {
		writeError(w, http.StatusBadRequest, "ProtonVPN не подключён")
		return
	}
	srv, ok := warp.ProtonServerByEndpoint(a, req.Endpoint)
	if !ok {
		writeError(w, http.StatusBadRequest, "сервера нет в списке ProtonVPN")
		return
	}
	via := a.ViaIface
	if req.ViaIface != nil {
		via = strings.TrimSpace(*req.ViaIface)
	}
	oldTunnel, oldKind := s.protonTunnel(a)
	if oldTunnel != nil {
		// Переключение сервера в существующем туннеле.
		oldEp := ""
		if len(oldTunnel.Peers) > 0 {
			oldEp = oldTunnel.Peers[0].Endpoint
		}
		if len(oldTunnel.Peers) == 0 {
			oldTunnel.Peers = []vpn.Peer{{}}
		}
		oldTunnel.Peers[0].Endpoint = srv.Endpoint
		oldTunnel.Peers[0].PublicKey = srv.PublicKey
		if err := oldTunnel.Save(oldKind); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if via != "" {
			if err := warp.ApplyProtonRoute(via, srv.Endpoint); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if oldEp != "" && (oldEp != srv.Endpoint || a.ViaIface != via) {
				warp.ClearProtonRoute(a.ViaIface, oldEp)
			}
		} else if a.ViaIface != "" && oldEp != "" {
			warp.ClearProtonRoute(a.ViaIface, oldEp)
		}
		if a.ViaIface != via {
			a.ViaIface = via
			if err := warp.SaveProton(a); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		if vpn.Status(oldKind, oldTunnel.ID).Up {
			if err := vpn.ApplyLive(oldKind, oldTunnel.ID); err != nil {
				_, _ = vpn.Down(oldKind, oldTunnel.ID)
				if _, uerr := vpn.Up(oldKind, oldTunnel.ID); uerr != nil {
					writeError(w, http.StatusInternalServerError, uerr.Error())
					return
				}
			}
			triggerTunnelHandshake(oldTunnel.ID)
		}
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.tunnel.switch",
			fmt.Sprintf("%s: %s → %s (%s)", oldTunnel.ID, oldEp, srv.Endpoint, srv.Name))
		writeJSON(w, http.StatusOK, map[string]any{
			"switched": true,
			"state":    s.protonResponse(a),
		})
		return
	}
	// Создание нового туннеля.
	id := protonTunnelID()
	if id == "" {
		writeError(w, http.StatusBadRequest, "нет свободного имени protonN")
		return
	}
	if via != "" {
		if err := warp.ApplyProtonRoute(via, srv.Endpoint); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if a.ViaIface != via {
		a.ViaIface = via
		if err := warp.SaveProton(a); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	t := &vpn.Tunnel{
		ID:         id,
		Name:       "ProtonVPN",
		Address:    warp.ProtonTunnelIPv4 + "/32",
		Table:      "off",
		PrivateKey: a.Secrets.PrivateKey,
		MTU:        1280,
		Amnezia:    protonTunnelObfs(),
		Peers: []vpn.Peer{{
			PublicKey:  srv.PublicKey,
			AllowedIPs: "0.0.0.0/0, ::/0",
			Endpoint:   srv.Endpoint,
			Keepalive:  25,
		}},
	}
	if err := t.Save(vpn.KindAWG); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := vpn.Up(vpn.KindAWG, id); err != nil {
		writeError(w, http.StatusInternalServerError, "туннель создан, но не запущен: "+err.Error())
		return
	}
	_ = s.SyncVPNAccess()
	_ = s.SyncVPNServerRules()
	triggerTunnelHandshake(id)

	if req.EnableAutopilot {
		s.addProtonAutopilot(id, via)
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "proton.tunnel.create",
		fmt.Sprintf("%s: %s (%s), via=%s", id, srv.Endpoint, srv.Name, via))
	resp := s.protonResponse(a)
	resp["created"] = true
	writeJSON(w, http.StatusOK, resp)
}

// addProtonAutopilot добавляет/заменяет профиль автопилота для туннеля.
// Для каскада через WARP (via != "") при уже включённом профиле WARP
// переводит автопилот в режим нескольких профилей — как в awg-manager:
// внешнему туннелю нужен свой сторож.
func (s *Server) addProtonAutopilot(id, via string) {
	cfg := s.warpAutopilot.Config()
	prof := warp.APProfile{
		ID: newProtonAPProfileID(), Name: "ProtonVPN", Enabled: true,
		TargetKind: vpn.KindAWG, TargetID: id,
		CheckIntervalSec: 60, FailThreshold: 2, CooldownSec: 120,
		Filters: warp.APFilters{
			Protocol: "awg", ExcludeColos: []string{"DME", "LED"},
			AllowedCountries: []string{}, MaxRttMs: 0, RequireTelegram: false,
		},
	}
	kept := make([]warp.APProfile, 0, len(cfg.Profiles)+1)
	hasOtherEnabled := false
	for _, p := range cfg.Profiles {
		if p.TargetKind == prof.TargetKind && p.TargetID == prof.TargetID {
			continue
		}
		if p.Enabled {
			hasOtherEnabled = true
		}
		kept = append(kept, p)
	}
	cfg.Profiles = append(kept, prof)
	if cfg.ProfileMode == "single" || cfg.ProfileMode == "" {
		if strings.TrimSpace(via) != "" && hasOtherEnabled {
			cfg.ProfileMode = "multi"
			cfg.ActiveProfileID = ""
			log.Printf("proton autopilot: включён режим нескольких профилей (каскад через %s)", strings.TrimSpace(via))
		} else {
			cfg.ActiveProfileID = prof.ID
		}
	}
	if _, err := s.warpAutopilot.SaveConfig(cfg); err != nil {
		log.Printf("proton autopilot: %v", err)
	}
}

// reapplyProtonRoute восстанавливает host-маршрут Proton-сервера через WARP.
func (s *Server) reapplyProtonRoute() {
	a, err := warp.LoadProton()
	if err != nil || a == nil || a.ViaIface == "" {
		return
	}
	t, _ := s.protonTunnel(a)
	if t == nil || len(t.Peers) == 0 {
		return
	}
	if err := warp.ApplyProtonRoute(a.ViaIface, t.Peers[0].Endpoint); err != nil {
		log.Printf("proton route: %v", err)
	}
}
