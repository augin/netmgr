package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/dnsresolve"
	"netmgr/internal/firewall"
)

// dnsBackupPath — резервная копия resolv.conf до первого вмешательства.
func (s *Server) dnsBackupPath() string {
	return filepath.Join(filepath.Dir(s.cfg.StateFile), "resolv.conf.bak")
}

// applyDNS применяет настройки DNS: запускает форвардер (DoT) и
// записывает /etc/resolv.conf. Порядок важен: сначала слушатель,
// затем переключение резолвера — иначе система останется без DNS.
func (s *Server) applyDNS(st dnsresolve.Settings) error {
	if err := st.Validate(); err != nil {
		return err
	}
	if err := s.resolver.Apply(st); err != nil {
		return fmt.Errorf("DNS-форвардер: %w", err)
	}
	if err := dnsresolve.ApplyResolvConf(st.Mode, st.Servers, s.dnsBackupPath()); err != nil {
		return fmt.Errorf("запись %s: %w", dnsresolve.ResolvConf, err)
	}
	return nil
}

// handleDNSGet возвращает настройки DNS и состояние резолвера.
func (s *Server) handleDNSGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": s.currentState().DNS,
		"catalog":  dnsresolve.Catalog,
		"status": map[string]any{
			"listener":    s.resolver.Running(),
			"upstreams":   s.resolver.Servers(),
			"resolv_conf": dnsresolve.ResolvConfContent(),
		},
	})
}

// handleDNSPut применяет глобальные настройки DNS.
func (s *Server) handleDNSPut(w http.ResponseWriter, r *http.Request) {
	var req dnsresolve.Settings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyDNS(req); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	st := s.currentState()
	st.DNS = req
	if err := firewall.SaveState(s.cfg.StateFile, &st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	*s.state = st
	s.mu.Unlock()

	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "dns.set",
		fmt.Sprintf("mode=%s servers=%v", req.Mode, req.Servers))
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": req,
		"status": map[string]any{
			"listener":    s.resolver.Running(),
			"upstreams":   s.resolver.Servers(),
			"resolv_conf": dnsresolve.ResolvConfContent(),
		},
	})
}

// handleDNSTest проверяет разрешение имён через системный резолвер.
func (s *Server) handleDNSTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeJSON(r, &req)
	if req.Name == "" {
		req.Name = "example.com"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	start := time.Now()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", req.Name)
	elapsed := time.Since(start).Round(time.Millisecond)

	resp := map[string]any{
		"name":        req.Name,
		"elapsed_ms":  elapsed.Milliseconds(),
		"resolv_conf": dnsresolve.ResolvConfContent(),
	}
	if err != nil {
		resp["error"] = err.Error()
	} else {
		list := make([]string, 0, len(ips))
		for _, ip := range ips {
			list = append(list, ip.String())
		}
		resp["addresses"] = list
	}
	writeJSON(w, http.StatusOK, resp)
}
