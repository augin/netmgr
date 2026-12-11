package server

import (
	"fmt"
	"net/http"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/firewall"
)

// handleEgress возвращает правила исходящего NAT («Выход»).
func (s *Server) handleEgress(w http.ResponseWriter, r *http.Request) {
	st := s.currentState()
	writeJSON(w, http.StatusOK, map[string]any{
		"egress":         st.Egress,
		"nat_interfaces": st.NATInterfaces,
	})
}

// handleEgressCreate добавляет правило исходящего NAT.
func (s *Server) handleEgressCreate(w http.ResponseWriter, r *http.Request) {
	var rule firewall.EgressRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule.ID = firewall.NewEgressID()
	rule.CreatedAt = time.Now()
	if err := rule.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	st := s.currentState()
	st.Egress = append(st.Egress, rule)
	if err := firewall.ValidateEgress(st.Egress); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyState(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "egress.create",
		fmt.Sprintf("%s: %s → %s", rule.Name, rule.Source, rule.Address))
	writeJSON(w, http.StatusOK, rule)
}

// handleEgressUpdate изменяет правило исходящего NAT.
func (s *Server) handleEgressUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req firewall.EgressRule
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
	for i := range st.Egress {
		if st.Egress[i].ID == id {
			req.CreatedAt = st.Egress[i].CreatedAt
			st.Egress[i] = req
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "правило выхода не найдено")
		return
	}
	if err := firewall.ValidateEgress(st.Egress); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyState(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "egress.update",
		fmt.Sprintf("%s: %s → %s (включено %v)", req.Name, req.Source, req.Address, req.Enabled))
	writeJSON(w, http.StatusOK, req)
}

// handleEgressDelete удаляет правило исходящего NAT.
func (s *Server) handleEgressDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := s.currentState()
	found := false
	var deleted firewall.EgressRule
	rules := make([]firewall.EgressRule, 0, len(st.Egress))
	for _, rule := range st.Egress {
		if rule.ID == id {
			found = true
			deleted = rule
			continue
		}
		rules = append(rules, rule)
	}
	if !found {
		writeError(w, http.StatusNotFound, "правило выхода не найдено")
		return
	}
	st.Egress = rules
	if err := s.applyState(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "egress.delete",
		fmt.Sprintf("%s: %s → %s", deleted.Name, deleted.Source, deleted.Address))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
