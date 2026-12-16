package server

import (
	"net/http"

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
	writeJSON(w, http.StatusOK, map[string]any{"scan": s.warpScanner.State()})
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

// handleWarpAccountUpdate — правка учётной записи (пока: endpoint
// подключения, выбранный из результатов скана).
func (s *Server) handleWarpAccountUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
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
	ep := warp.NormalizeEndpoint(req.Endpoint)
	if ep == "" {
		writeError(w, http.StatusBadRequest, "некорректный endpoint: укажите адрес и порт")
		return
	}
	acct.Endpoint = ep
	if err := warp.Save(acct); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.endpoint", "endpoint="+ep)
	writeJSON(w, http.StatusOK, map[string]any{"account": warpView(acct)})
}
