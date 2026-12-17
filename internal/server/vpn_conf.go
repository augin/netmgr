package server

// Выдача клиенту конфигурации: .conf для скачивания и QR-код.

import (
	"fmt"
	"net/http"
	"strings"

	"netmgr/internal/config"
	"netmgr/internal/qr"
	"netmgr/internal/vpn"
)

// clientConfText собирает .conf клиента; второй результат — код HTTP.
func (s *Server) clientConfText(kind, id, pub string) (string, int, error) {
	t, err := vpn.Read(kind, id)
	if err != nil {
		return "", http.StatusNotFound, fmt.Errorf("сервер не найден")
	}
	meta := s.vpnServerMeta(kind, id)
	mc, inMeta := meta.Clients[pub]
	var peer *vpn.Peer
	for i := range t.Peers {
		if t.Peers[i].PublicKey == pub {
			peer = &t.Peers[i]
			break
		}
	}
	if peer == nil && mc.Peer != nil {
		peer = mc.Peer // конфиг скачивается и для выключенного клиента
	}
	if peer == nil {
		return "", http.StatusNotFound, fmt.Errorf("клиент не найден")
	}
	if !inMeta || mc.PrivateKey == "" {
		return "", http.StatusBadRequest, fmt.Errorf(
			"приватный ключ клиента неизвестен: конфигурация создана вне панели")
	}
	host, err := resolveEndpoint(meta.EndpointHost, s.wanIP())
	if err != nil {
		return "", http.StatusBadRequest, err
	}
	conf, err := clientConf(t, *peer, mc,
		meta.NATModeValue() != config.VPNNATModeNone, host,
		meta.DomainRouting, s.fakeIPPool())
	if err != nil {
		return "", http.StatusInternalServerError, err
	}
	return conf, 0, nil
}

// resolveEndpoint — хост подключения для .conf клиента: явный Endpoint
// из настроек сервера или (если не задан) внешний IP сервера.
func resolveEndpoint(host, wanIP string) (string, error) {
	host = strings.TrimSpace(host)
	if host != "" {
		return host, nil
	}
	if wanIP != "" {
		return wanIP, nil
	}
	return "", fmt.Errorf("не удалось определить внешний IP сервера — укажите «Endpoint клиентов» в настройках")
}

// handleVPNClientConf — скачивание .conf клиента.
func (s *Server) handleVPNClientConf(w http.ResponseWriter, r *http.Request) {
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
	conf, code, err := s.clientConfText(kind, id, pub)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	fname := sanitizeFilename(id + "-" + nameOf(s, kind, id, pub) + ".conf")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`,
			fname, pathEscapeUTF8(id+"-"+nameOf(s, kind, id, pub)+".conf")))
	_, _ = w.Write([]byte(conf))
}

// nameOf — имя клиента для имени файла.
func nameOf(s *Server, kind, id, pub string) string {
	if mc, ok := s.vpnServerMeta(kind, id).Clients[pub]; ok && mc.Name != "" {
		return mc.Name
	}
	return "client"
}

// handleVPNClientQR — QR-код .conf клиента (SVG).
func (s *Server) handleVPNClientQR(w http.ResponseWriter, r *http.Request) {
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
	conf, code, err := s.clientConfText(kind, id, pub)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	svg, err := qr.SVG(conf, 4)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(svg)
}

// clientConf собирает .conf клиента из конфигурации сервера.
// clientConf собирает .conf клиента. При включённой маршрутизации по
// доменам клиент получает DNS роутера и маршрут на пул fake-ip: без
// них трафик к доменам групп уходит мимо туннеля (например, по Wi-Fi).
func clientConf(t *vpn.Tunnel, peer vpn.Peer, mc config.VPNClientMeta, nat bool, host string,
	domainRouting bool, fakePool string) (string, error) {
	serverPub, err := vpn.PublicFromPrivate(t.PrivateKey)
	if err != nil || serverPub == "" {
		return "", fmt.Errorf("не удалось вычислить публичный ключ сервера")
	}
	ip := firstIP(peer.AllowedIPs)
	if ip == "" {
		return "", fmt.Errorf("у клиента не задан адрес")
	}
	prefix := 32
	if _, ipnet, err := parseServerNet(t.Address); err == nil {
		if ones, _ := ipnet.Mask.Size(); ones > 0 {
			prefix = ones
		}
	}
	allowed := v4Subnet(t.Address)
	if allowed == "" {
		return "", fmt.Errorf("не удалось определить подсеть сервера")
	}
	if nat {
		allowed = "0.0.0.0/0"
	} else if domainRouting && strings.TrimSpace(fakePool) != "" {
		// Адреса из пула firc должны уходить через туннель — иначе
		// клиент пошлёт их, например, в Wi-Fi сеть.
		allowed += ", " + strings.TrimSpace(fakePool)
	}
	serverIP := strings.SplitN(t.Address, "/", 2)[0]

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", mc.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/%d\n", ip, prefix)
	if domainRouting && serverIP != "" {
		fmt.Fprintf(&b, "DNS = %s\n", serverIP)
	}
	if t.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", t.MTU)
	}
	if a := t.Amnezia; a != nil {
		// Полный набор обфускации сервера: Jc..H4 (числа или диапазоны),
		// параметры AWG 3.0/3.1, сигнатура I1–I5.
		for _, kv := range a.ConfLines() {
			fmt.Fprintf(&b, "%s = %s\n", kv.Key, kv.Value)
		}
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", serverPub)
	if peer.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", peer.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s:%d\n", host, t.ListenPort)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String(), nil
}

// sanitizeFilename заменяет недопустимые символы в имени файла.
func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" || out == ".conf" {
		return "client.conf"
	}
	return out
}

// pathEscapeUTF8 — percent-encoding имени файла для filename* (RFC 5987).
func pathEscapeUTF8(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", []byte(string(r)))
	}
	return b.String()
}

// fakeIPPool — пул фейковых адресов firc (маршрутизация по доменам).
func (s *Server) fakeIPPool() string {
	if s.fircClient != nil {
		if doc, err := s.fircClient.Settings(); err == nil {
			if inner, ok := doc["settings"].(map[string]any); ok {
				if v, _ := inner["app.addressPool.v4.pool"].(string); strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return "198.18.0.0/15"
}
