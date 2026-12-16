package server

import (
	"fmt"
	"net/http"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/warp"
)

// handleWarpScanStart — запуск скана эндпоинтов WARP: перебор адресов
// пулов Cloudflare с проверкой рукопожатием WireGuard.
func (s *Server) handleWarpScanStart(w http.ResponseWriter, r *http.Request) {
	var params warp.ScanParams
	if err := decodeJSON(r, &params); err != nil {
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
	if err := s.warpScanner.Start(acct, params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.scan.start",
		"перебор эндпоинтов WARP")
	writeJSON(w, http.StatusOK, map[string]any{
		"scan":     s.warpScanner.State(),
		"findjunk": s.warpScanner.FindJunkState(),
	})
}

// handleWarpScanGet — состояние скана.
func (s *Server) handleWarpScanGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"scan": s.warpScanner.State()})
}

// handleWarpScanStop — остановка скана.
func (s *Server) handleWarpScanStop(w http.ResponseWriter, r *http.Request) {
	s.warpScanner.Stop()
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.scan.stop", "скан остановлен")
	writeJSON(w, http.StatusOK, map[string]any{"scan": s.warpScanner.State()})
}

// handleWarpAccountUpdate — правка учётной записи: endpoint подключения
// подключения, выбранный из результатов скана).
func (s *Server) handleWarpAccountUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
		Address  string `json:"address"` // IPv4 туннеля (скан и новые туннели)
		Obfs     *struct {
			Jc      int    `json:"jc"`
			Jmin    int    `json:"jmin"`
			Jmax    int    `json:"jmax"`
			Profile string `json:"profile"`
			Domain  string `json:"domain"`
		} `json:"obfs"` // активная обфускация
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
		writeError(w, http.StatusNotFound, "учётная запись WARP не зарегистрирована")
		return
	}
	detail := ""
	if ep := strings.TrimSpace(req.Endpoint); ep != "" {
		norm := warp.NormalizeEndpoint(ep)
		if norm == "" {
			writeError(w, http.StatusBadRequest, "некорректный endpoint: укажите адрес и порт")
			return
		}
		acct.Endpoint = norm
		detail = "endpoint=" + norm
	}
	if addr := strings.TrimSpace(req.Address); addr != "" {
		norm, err := warp.NormalizeAddress(addr)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		acct.AddressV4 = norm
		detail = "address=" + norm
	}
	if o := req.Obfs; o != nil {
		obfs, err := warp.MakeObfs(o.Profile, o.Domain, o.Jc, o.Jmin, o.Jmax)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		acct.Obfs = obfs
		detail = fmt.Sprintf("obfs: Jc %d (%d–%d) %s", obfs.Jc, obfs.Jmin, obfs.Jmax, obfs.Profile)
		if n, err := s.syncWarpTunnels(acct); err != nil {
			writeError(w, http.StatusInternalServerError,
				"обфускация сохранена, но туннели не обновлены: "+err.Error())
			return
		} else if n > 0 {
			detail += fmt.Sprintf("; туннелей обновлено: %d", n)
		}
	}
	if detail == "" {
		writeError(w, http.StatusBadRequest, "укажите endpoint, address или obfs")
		return
	}
	if err := warp.Save(acct); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.account.update", detail)
	writeJSON(w, http.StatusOK, map[string]any{"account": warpView(acct)})
}

// handleWarpLicense — привязка ключа WARP+ (PUT /reg/{id}/account).
func (s *Server) handleWarpLicense(w http.ResponseWriter, r *http.Request) {
	var req struct {
		License string `json:"license"`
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
		writeError(w, http.StatusNotFound, "учётная запись WARP не зарегистрирована")
		return
	}
	if err := warp.ApplyLicense(r.Context(), nil, acct, req.License); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := warp.Save(acct); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.license", "ключ WARP+ привязан")
	writeJSON(w, http.StatusOK, map[string]any{"account": warpView(acct)})
}

// handleWarpRotate — перевыпуск ключа на месте; существующим клиентам
// понадобится новый .conf.
func (s *Server) handleWarpRotate(w http.ResponseWriter, r *http.Request) {
	acct, err := warp.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acct == nil {
		writeError(w, http.StatusNotFound, "учётная запись WARP не зарегистрирована")
		return
	}
	if err := warp.RotateKey(r.Context(), nil, acct); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := warp.Save(acct); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.rotate",
		"ключ перевыпущен — клиентам нужен новый .conf")
	writeJSON(w, http.StatusOK, map[string]any{"account": warpView(acct)})
}

// handleWarpFJStart — запуск подбора маскировки (find-junk).
func (s *Server) handleWarpFJStart(w http.ResponseWriter, r *http.Request) {
	var params warp.FindJunkParams
	if err := decodeJSON(r, &params); err != nil {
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
	if err := s.warpScanner.FindJunkStart(acct, params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.findjunk.start",
		fmt.Sprintf("профиль=%s порог=%d%%", params.Profile, params.Threshold))
	writeJSON(w, http.StatusOK, map[string]any{"findjunk": s.warpScanner.FindJunkState()})
}

// handleWarpFJGet — состояние подбора маскировки.
func (s *Server) handleWarpFJGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"findjunk": s.warpScanner.FindJunkState()})
}

// handleWarpFJStop — остановка подбора.
func (s *Server) handleWarpFJStop(w http.ResponseWriter, r *http.Request) {
	s.warpScanner.FindJunkStop()
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.findjunk.stop", "подбор остановлен")
	writeJSON(w, http.StatusOK, map[string]any{"findjunk": s.warpScanner.FindJunkState()})
}
