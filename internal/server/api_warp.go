package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/warp"
)

// warpAccountView — публичное представление учётной записи WARP:
// приватный ключ и токен не покидают сервер (кроме скачивания .conf).
type warpAccountView struct {
	ID            string            `json:"id"` // Device ID (UUID регистрации)
	AddressV4     string            `json:"address_v4"`
	AddressV6     string            `json:"address_v6,omitempty"`
	PublicKey     string            `json:"public_key"`
	PeerPublicKey string            `json:"peer_public_key"`
	AccountType   string            `json:"account_type,omitempty"`
	WarpPlus      bool              `json:"warp_plus"`
	Imported      bool              `json:"imported"`
	Endpoint      string            `json:"endpoint"`
	Obfs          *warp.AccountObfs `json:"obfs,omitempty"` // активная обфускация
	CreatedAt     time.Time         `json:"created_at"`
}

func warpView(a *warp.Account) warpAccountView {
	return warpAccountView{
		ID:            a.ID,
		AddressV4:     a.AddressV4,
		AddressV6:     a.AddressV6,
		PublicKey:     a.PublicKey,
		PeerPublicKey: a.PeerPublicKey,
		AccountType:   a.AccountType,
		WarpPlus:      a.WarpPlus,
		Imported:      a.Imported,
		Endpoint:      a.Endpoint,
		Obfs:          a.Obfs,
		CreatedAt:     a.CreatedAt,
	}
}

// handleWarpAccountGet — состояние учётной записи WARP.
func (s *Server) handleWarpAccountGet(w http.ResponseWriter, r *http.Request) {
	a, err := warp.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{"account": nil}
	if a != nil {
		resp["account"] = warpView(a)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleWarpAccountPost — регистрация новой учётной записи или импорт
// готовой конфигурации ({\"import\": \"...\"}).
func (s *Server) handleWarpAccountPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Import string `json:"import"`
		Proxy  string `json:"proxy"` // HTTP-прокси для регистрации
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var (
		a     *warp.Account
		err   error
		audit string
	)
	if text := strings.TrimSpace(req.Import); text != "" {
		a, err = warp.Import(text)
		audit = "warp.import"
	} else {
		a, err = warp.RegisterViaProxy(r.Context(), req.Proxy)
		audit = "warp.register"
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := warp.Save(a); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), audit,
		fmt.Sprintf("адрес=%s тип=%s", a.AddressV4, a.AccountType))
	writeJSON(w, http.StatusOK, map[string]any{"account": warpView(a)})
}

// handleWarpAccountDelete — удаление учётной записи WARP.
func (s *Server) handleWarpAccountDelete(w http.ResponseWriter, r *http.Request) {
	if err := warp.Delete(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "warp.delete", "учётная запись удалена")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleWarpConf — скачивание конфигурации WireGuard для клиента WARP.
func (s *Server) handleWarpConf(w http.ResponseWriter, r *http.Request) {
	a, err := warp.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a == nil {
		writeError(w, http.StatusNotFound, "учётная запись WARP не зарегистрирована")
		return
	}
	// ?endpoint= — конфиг для конкретного узла (кнопка в таблице).
	if q := strings.TrimSpace(r.URL.Query().Get("endpoint")); q != "" {
		norm := warp.NormalizeEndpoint(q)
		if norm == "" {
			writeError(w, http.StatusBadRequest, "некорректный endpoint")
			return
		}
		cp := *a
		cp.Endpoint = norm
		a = &cp
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="warp.conf"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(a.Conf()))
}
