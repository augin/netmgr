package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"netmgr/internal/auth"
	"netmgr/internal/firc"
)

// fircUnavailable отвечает, если демон firc не запущен или не установлен.
func (s *Server) fircUnavailable(w http.ResponseWriter) bool {
	if s.fircClient == nil || !s.fircClient.Available() {
		writeError(w, http.StatusServiceUnavailable,
			"firc не запущен: установите его в разделе «Дополнения» (сервис firc)")
		return true
	}
	return false
}

// fircFail переводит ошибку API firc в ответ панели.
func fircFail(w http.ResponseWriter, err error) {
	var fe *firc.Error
	if errors.As(err, &fe) {
		status := fe.Status
		if status == 0 || status >= 500 {
			status = http.StatusBadGateway
		}
		body := map[string]any{"error": fe.Text}
		if fe.Field != "" {
			body["field"] = fe.Field
		}
		if fe.Group != "" {
			body["group"] = fe.Group
		}
		writeJSON(w, status, body)
		return
	}
	writeError(w, http.StatusBadGateway, err.Error())
}

func (s *Server) handleFircStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"socket": false}
	if s.fircClient != nil && s.fircClient.Available() {
		out["socket"] = true
		if settings, err := s.fircClient.Settings(); err == nil {
			out["settings"] = settings
		} else {
			out["error"] = err.Error()
		}
		if dns, err := s.fircClient.DNSProxy(); err == nil {
			out["dns_proxy"] = dns
		}
		if nf, err := s.fircClient.Netfilter(); err == nil {
			out["netfilter"] = nf
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFircGroups(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	groups, err := s.fircClient.Groups()
	if err != nil {
		fircFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) handleFircInterfaces(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	ifaces, err := s.fircClient.Interfaces()
	if err != nil {
		fircFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": ifaces})
}

// fircBody читает произвольный JSON-объект тела запроса.
func fircBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	var body map[string]any
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return body, true
}

func (s *Server) handleFircGroupCreate(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	body, ok := fircBody(w, r)
	if !ok {
		return
	}
	out, err := s.fircClient.CreateGroup(body)
	if err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.group.create",
		fmt.Sprintf("%v (интерфейс %v)", body["name"], body["interface"]))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFircGroupUpdate(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	body, ok := fircBody(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	// firc принимает название и интерфейс как есть: пропущенное поле
	// он стирает, в отличие от остальных. Пропущенные значения
	// восстанавливаем из текущей записи группы.
	s.fircKeepGroupFields(id, body)
	out, err := s.fircClient.UpdateGroup(id, body)
	if err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.group.update",
		fmt.Sprintf("%v (%s): интерфейс %v, включена %v", body["name"], id, body["interface"], body["enable"]))
	writeJSON(w, http.StatusOK, out)
}

// fircKeepGroupFields дополняет запрос изменения группы теми полями,
// без которых firc затирает запись: название и интерфейс.
func (s *Server) fircKeepGroupFields(id string, body map[string]any) {
	_, hasName := body["name"]
	_, hasIface := body["interface"]
	if hasName && hasIface {
		return
	}
	current, err := s.fircClient.Group(id)
	if err != nil {
		return
	}
	if !hasName {
		body["name"] = current["name"]
	}
	if !hasIface {
		body["interface"] = current["interface"]
	}
}

func (s *Server) handleFircGroupDelete(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	id := r.PathValue("id")
	if err := s.fircClient.DeleteGroup(id); err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.group.delete", id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFircRuleCreate(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	body, ok := fircBody(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	out, err := s.fircClient.CreateRule(id, body)
	if err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.rule.create",
		fmt.Sprintf("группа %s: %v %v", id, body["type"], body["rule"]))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFircRuleUpdate(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	body, ok := fircBody(w, r)
	if !ok {
		return
	}
	id, rule := r.PathValue("id"), r.PathValue("rule")
	out, err := s.fircClient.UpdateRule(id, rule, body)
	if err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.rule.update",
		fmt.Sprintf("группа %s, правило %s: включено %v", id, rule, body["enable"]))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFircRuleDelete(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	id, rule := r.PathValue("id"), r.PathValue("rule")
	if err := s.fircClient.DeleteRule(id, rule); err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.rule.delete",
		fmt.Sprintf("группа %s, правило %s", id, rule))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFircEvents(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	since, _ := strconv.Atoi(r.URL.Query().Get("since"))
	out, err := s.fircClient.Events(since)
	if err != nil {
		fircFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleFircRestart(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	if err := s.fircClient.Restart(); err != nil {
		fircFail(w, err)
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.restart", "")
	writeJSON(w, http.StatusOK, map[string]bool{"restarting": true})
}
