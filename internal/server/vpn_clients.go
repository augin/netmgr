package server

// Клиенты серверов VPN: добавление, изменение (имя, адрес, включённость),
// удаление. Включённость — парковка пира, применяется без перезапуска.

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/vpn"
)

// setVPNClientMeta сохраняет метаданные клиента.
func (s *Server) setVPNClientMeta(kind, id, pub string, mc config.VPNClientMeta) {
	key := config.VPNServerKey(kind, id)
	if s.cfg.VPNServers == nil {
		s.cfg.VPNServers = map[string]config.VPNServerMeta{}
	}
	meta := s.cfg.VPNServers[key]
	if meta.Clients == nil {
		meta.Clients = map[string]config.VPNClientMeta{}
	}
	meta.Clients[pub] = mc
	s.cfg.VPNServers[key] = meta
}

// applyLiveIfUp применяет конфиг к поднятому интерфейсу без перезапуска.
func (s *Server) applyLiveIfUp(kind, id string) {
	if vpn.Status(kind, id).Up {
		_ = vpn.ApplyLive(kind, id)
	}
}

// handleVPNClientCreate — добавление клиента: генерирует ключи,
// назначает свободный адрес в подсети сервера.
func (s *Server) handleVPNClientCreate(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	id := r.PathValue("id")
	if !validVPNKind(kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	var req struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := vpn.Read(kind, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "сервер не найден")
		return
	}

	ip := strings.TrimSpace(req.IP)
	if ip == "" {
		ip, err = nextClientIP(t, s.parkedIPs(kind, id))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			writeError(w, http.StatusBadRequest, "некорректный адрес клиента")
			return
		}
		_, ipnet, err := parseServerNet(t.Address)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !ipnet.Contains(parsed) {
			writeError(w, http.StatusBadRequest, "адрес вне подсети сервера")
			return
		}
		used := serverUsedIPs(t)
		for parked := range s.parkedIPs(kind, id) {
			used[parked] = true
		}
		if used[parsed.String()] {
			writeError(w, http.StatusConflict, "адрес уже занят")
			return
		}
		ip = parsed.String()
	}

	priv, pub, err := vpn.GenerateKeypair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.Peers = append(t.Peers, vpn.Peer{PublicKey: pub, AllowedIPs: ip + "/32"})
	if err := t.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	meta := config.VPNClientMeta{
		Name:       strings.TrimSpace(req.Name),
		PrivateKey: priv,
	}
	// Сигнатура I1–I5 клиента AWG генерируется сразу (у пира своя).
	if kind == vpn.KindAWG && t.Amnezia != nil {
		sig, err := newClientSignature(t)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		meta.Signature = sig
	}
	s.setVPNClientMeta(kind, id, pub, meta)
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyLiveIfUp(kind, id)
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.client.add",
		fmt.Sprintf("%s/%s: %s %s", kind, id, strings.TrimSpace(req.Name), ip))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(kind, t)})
}

// handleVPNClientUpdate — изменение имени, адреса и включённости клиента.
func (s *Server) handleVPNClientUpdate(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	id := r.PathValue("id")
	if !validVPNKind(kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	pub, err := segToClientPublic(r.PathValue("pub"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Name     string `json:"name"`
		IP       string `json:"ip"`
		Disabled *bool  `json:"disabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := vpn.Read(kind, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "сервер не найден")
		return
	}
	key := config.VPNServerKey(kind, id)
	meta := s.cfg.VPNServers[key]
	mc := meta.Clients[pub]

	liveIdx := -1
	for i := range t.Peers {
		if t.Peers[i].PublicKey == pub {
			liveIdx = i
			break
		}
	}
	if liveIdx < 0 && mc.Peer == nil {
		writeError(w, http.StatusNotFound, "клиент не найден")
		return
	}

	// Переключение включённости: выключенный пир уходит в парковку
	// (wg не умеет отключать пиров штатно), включённый — возвращается.
	if req.Disabled != nil && *req.Disabled != mc.Disabled {
		if *req.Disabled {
			if liveIdx < 0 {
				writeError(w, http.StatusNotFound, "клиент не найден")
				return
			}
			p := t.Peers[liveIdx]
			t.Peers = append(t.Peers[:liveIdx], t.Peers[liveIdx+1:]...)
			mc.Peer = &p
			mc.Disabled = true
			liveIdx = -1
		} else {
			if mc.Peer != nil {
				t.Peers = append(t.Peers, *mc.Peer)
				mc.Peer = nil
				liveIdx = len(t.Peers) - 1
			}
			mc.Disabled = false
		}
	}

	// Актуальный пир: живой или в парковке.
	var peer *vpn.Peer
	if liveIdx >= 0 {
		peer = &t.Peers[liveIdx]
	} else if mc.Peer != nil {
		peer = mc.Peer
	}
	if peer == nil {
		writeError(w, http.StatusNotFound, "клиент не найден")
		return
	}

	mc.Name = strings.TrimSpace(req.Name)
	ip := strings.TrimSpace(req.IP)
	if ip != "" && ip != firstIP(peer.AllowedIPs) {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			writeError(w, http.StatusBadRequest, "некорректный адрес клиента")
			return
		}
		_, ipnet, err := parseServerNet(t.Address)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !ipnet.Contains(parsed) {
			writeError(w, http.StatusBadRequest, "адрес вне подсети сервера")
			return
		}
		used := serverUsedIPs(t)
		for parked := range s.parkedIPs(kind, id) {
			used[parked] = true
		}
		delete(used, firstIP(peer.AllowedIPs)) // свой адрес не конфликт
		if used[parsed.String()] {
			writeError(w, http.StatusConflict, "адрес уже занят")
			return
		}
		peer.AllowedIPs = parsed.String() + "/32"
	}

	if err := t.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.setVPNClientMeta(kind, id, pub, mc)
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyLiveIfUp(kind, id)
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.client.update",
		fmt.Sprintf("%s/%s: %s %s disabled=%v", kind, id, mc.Name,
			firstIP(peer.AllowedIPs), mc.Disabled))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(kind, t)})
}

// handleVPNClientDelete — удаление клиента из сервера.
func (s *Server) handleVPNClientDelete(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	id := r.PathValue("id")
	if !validVPNKind(kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	pub, err := segToClientPublic(r.PathValue("pub"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := vpn.Read(kind, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "сервер не найден")
		return
	}
	idx := -1
	for i := range t.Peers {
		if t.Peers[i].PublicKey == pub {
			idx = i
			break
		}
	}
	key := config.VPNServerKey(kind, id)
	meta := s.cfg.VPNServers[key]
	mc, inMeta := meta.Clients[pub]
	if idx < 0 && !inMeta {
		writeError(w, http.StatusNotFound, "клиент не найден")
		return
	}
	if idx >= 0 {
		t.Peers = append(t.Peers[:idx], t.Peers[idx+1:]...)
		if err := t.Save(kind); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.applyLiveIfUp(kind, id)
	}
	if inMeta {
		delete(meta.Clients, pub)
		s.cfg.VPNServers[key] = meta
		if err := s.saveConfig(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.client.delete",
		fmt.Sprintf("%s/%s: %s", kind, id, mc.Name))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(kind, t)})
}
