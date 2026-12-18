package server

import (
	"net/http"
	"sort"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/vpn"
	"netmgr/internal/warp"
)

// warpAPTargetView — туннель, доступный автопилоту (WARP).
type warpAPTargetView struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint,omitempty"`
	Up       bool   `json:"up"`
	IsProton bool   `json:"is_proton,omitempty"`
}

// warpAPTargets — список WARP-туннелей для привязки профилей.
// Серверные конфиги и обычные (не-WARP) туннели не предлагаются.
func (s *Server) warpAPTargets() []warpAPTargetView {
	out := []warpAPTargetView{}
	protonPriv := ""
	if pa, _ := warp.LoadProton(); pa != nil {
		protonPriv = pa.Secrets.PrivateKey
	}
	for _, kind := range []string{vpn.KindAWG, vpn.KindWireGuard} {
		tunnels, err := vpn.List(kind)
		if err != nil {
			continue
		}
		for _, t := range tunnels {
			if _, isSrv := s.cfg.VPNServers[config.VPNServerKey(kind, t.ID)]; isSrv {
				continue
			}
			isProton := protonPriv != "" && t.PrivateKey == protonPriv
			if !isProton && strings.HasPrefix(strings.ToLower(t.ID), "proton") {
				isProton = true
			}
			isWarp := strings.HasPrefix(strings.ToUpper(t.Name), "WARP") || strings.HasPrefix(t.ID, "warp")
			if !isWarp && !isProton {
				continue
			}
			ep := ""
			if len(t.Peers) > 0 {
				ep = t.Peers[0].Endpoint
			}
			out = append(out, warpAPTargetView{
				Kind: kind, ID: t.ID, Name: t.Name, Endpoint: ep,
				Up: vpn.Status(kind, t.ID).Up, IsProton: isProton,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Server) warpAPView() map[string]any {
	st := s.warpAutopilot.State()
	return map[string]any{
		"config":  st.Config,
		"watch":   st.Watch,
		"stats":   st.Stats,
		"history": st.History,
		"targets": s.warpAPTargets(),
	}
}

// handleWarpAPGet — состояние автопилота WARP.
func (s *Server) handleWarpAPGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.warpAPView())
}

// handleWarpAPPut — сохранение профилей автопилота WARP.
func (s *Server) handleWarpAPPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config *warp.APConfig `json:"config"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Config == nil {
		writeError(w, http.StatusBadRequest, "не передана конфигурация автопилота")
		return
	}
	cfg, err := s.warpAutopilot.SaveConfig(*req.Config)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.autopilot.save",
		"профилей: "+itoa(len(cfg.Profiles)))
	writeJSON(w, http.StatusOK, s.warpAPView())
}

// handleWarpAPStatsReset — сброс статистики профиля (или всех).
func (s *Server) handleWarpAPStatsReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProfileID string `json:"profile_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.warpAutopilot.ResetStats(strings.TrimSpace(req.ProfileID))
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.autopilot.stats.reset",
		"profile="+strings.TrimSpace(req.ProfileID))
	writeJSON(w, http.StatusOK, s.warpAPView())
}

// handleWarpAPHistoryClear — очистка журнала автоподмен.
func (s *Server) handleWarpAPHistoryClear(w http.ResponseWriter, r *http.Request) {
	if err := s.warpAutopilot.ClearHistory(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.autopilot.history.clear", "")
	writeJSON(w, http.StatusOK, s.warpAPView())
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
