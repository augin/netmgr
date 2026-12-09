package server

import (
	"fmt"
	"log"
	"net/http"

	"netmgr/internal/auth"
	"netmgr/internal/firewall"
	"netmgr/internal/netroute"
)

// commitRoutes применяет статические маршруты и сохраняет состояние.
func (s *Server) commitRoutes(st firewall.State) error {
	enabled := make([]netroute.Route, 0, len(st.Routes))
	for _, route := range st.Routes {
		if route.Enabled {
			enabled = append(enabled, route)
		}
	}
	applied, _, err := netroute.Apply(st.AppliedRoutes, enabled)
	st.AppliedRoutes = applied

	if saveErr := firewall.SaveState(s.cfg.StateFile, &st); saveErr != nil {
		return saveErr
	}
	s.mu.Lock()
	*s.state = st
	s.mu.Unlock()
	return err
}

// handleStaticRoutes возвращает статические маршруты.
func (s *Server) handleStaticRoutes(w http.ResponseWriter, r *http.Request) {
	st := s.currentState()
	writeJSON(w, http.StatusOK, map[string]any{
		"routes":  st.Routes,
		"applied": st.AppliedRoutes,
	})
}

// handleStaticRouteCreate добавляет статический маршрут.
func (s *Server) handleStaticRouteCreate(w http.ResponseWriter, r *http.Request) {
	var route netroute.Route
	if err := decodeJSON(r, &route); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	route.ID = netroute.NewID()
	if err := route.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	st := s.currentState()
	st.Routes = append(st.Routes, route)
	if err := s.commitRoutes(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "route.create",
		fmt.Sprintf("%s: %s via %s dev %s metric %d",
			route.Name, route.Destination, route.Gateway, route.Interface, route.Metric))
	writeJSON(w, http.StatusOK, route)
}

// handleStaticRouteUpdate изменяет статический маршрут.
func (s *Server) handleStaticRouteUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req netroute.Route
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ID = id
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	st := s.currentState()
	found := false
	for i := range st.Routes {
		if st.Routes[i].ID == id {
			st.Routes[i] = req
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "маршрут не найден")
		return
	}
	if err := s.commitRoutes(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "route.update",
		fmt.Sprintf("%s: %s via %s dev %s metric %d",
			req.Name, req.Destination, req.Gateway, req.Interface, req.Metric))
	writeJSON(w, http.StatusOK, req)
}

// handleStaticRouteDelete удаляет статический маршрут.
func (s *Server) handleStaticRouteDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := s.currentState()
	found := false
	var deleted netroute.Route
	routes := make([]netroute.Route, 0, len(st.Routes))
	for _, route := range st.Routes {
		if route.ID == id {
			found = true
			deleted = route
			continue
		}
		routes = append(routes, route)
	}
	if !found {
		writeError(w, http.StatusNotFound, "маршрут не найден")
		return
	}
	st.Routes = routes
	if err := s.commitRoutes(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "route.delete",
		fmt.Sprintf("%s: %s", deleted.Name, deleted.Destination))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// applyRoutesAtStartup восстанавливает маршруты при запуске службы и
// устанавливает скрипт if-up.d для переприменения при поднятии интерфейсов.
func ApplyRoutesAtStartup(state *firewall.State, ifupScript, binary string) {
	if err := netroute.WriteIfUpScript(ifupScript, binary); err != nil {
		log.Printf("внимание: не удалось установить скрипт if-up.d: %v", err)
	}
	enabled := make([]netroute.Route, 0, len(state.Routes))
	for _, route := range state.Routes {
		if route.Enabled {
			enabled = append(enabled, route)
		}
	}
	if _, err := netroute.ApplyOnly(enabled); err != nil {
		log.Printf("внимание: не удалось применить статические маршруты: %v", err)
	}
}
