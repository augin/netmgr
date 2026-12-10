package server

// Серверы VPN: конфигурации WireGuard/AmneziaWG с ListenPort —
// настройки доступа (режимы NAT, Endpoint клиентов, доступ в LAN),
// управление клиентами (пирами) с экспортом .conf и QR-кодом.

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/firewall"
	"netmgr/internal/qr"
	"netmgr/internal/vpn"
)

// peerOnlineWindow — секунды без рукопожатия, после которых клиент
// считается офлайн.
const peerOnlineWindow = 180

// vpnClientView — клиент сервера VPN в ответе API.
type vpnClientView struct {
	PublicKey     string `json:"public_key"`
	Seg           string `json:"seg"` // url-safe идентификатор для путей API
	Name          string `json:"name"`
	IP            string `json:"ip"`
	AllowedIPs    string `json:"allowed_ips"`
	Endpoint      string `json:"endpoint"`
	Online        bool   `json:"online"`
	Disabled      bool   `json:"disabled"`
	LastHandshake int64  `json:"last_handshake"`
	Rx            uint64 `json:"rx"`
	Tx            uint64 `json:"tx"`
	HasConf       bool   `json:"has_conf"` // приватный ключ известен — .conf скачиваем
}

// vpnServerView — сервер VPN в ответе API.
type vpnServerView struct {
	Kind         string             `json:"kind"`
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Up           bool               `json:"up"`
	Boot         bool               `json:"boot"`
	Address      string             `json:"address"`
	ListenPort   int                `json:"listen_port"`
	MTU          int                `json:"mtu"`
	EndpointHost string             `json:"endpoint_host"`
	NatMode      string             `json:"nat_mode"`
	LANAccess    []string           `json:"lan_access"`
	Amnezia      *vpn.AmneziaParams `json:"amnezia,omitempty"`
	Rx           uint64             `json:"rx"`
	Tx           uint64             `json:"tx"`
	Online       int                `json:"online"`
	Clients      []vpnClientView    `json:"clients"`
	Message      string             `json:"message,omitempty"`
}

func validVPNKind(kind string) bool {
	return kind == vpn.KindWireGuard || kind == vpn.KindAWG
}

// clientSeg — url-safe идентификатор публичного ключа клиента в пути API.
func clientSeg(pub string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(pub))
}

// segToClientPublic — обратное преобразование идентификатора клиента.
func segToClientPublic(seg string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil || len(raw) == 0 {
		return "", fmt.Errorf("некорректный идентификатор клиента")
	}
	return string(raw), nil
}

// firstIP — первый адрес из списка AllowedIPs ("10.0.0.2/32, …" → "10.0.0.2").
func firstIP(allowed string) string {
	for _, part := range strings.Split(allowed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "/"); idx >= 0 {
			return part[:idx]
		}
		return part
	}
	return ""
}

// shortKey — короткое обозначение публичного ключа для списка.
func shortKey(pub string) string {
	if len(pub) > 8 {
		return pub[:8] + "…"
	}
	return pub
}

// parseServerNet — первый IPv4-адрес и подсеть сервера из конфигурации.
func parseServerNet(address string) (net.IP, *net.IPNet, error) {
	for _, part := range strings.Split(address, ",") {
		part = strings.TrimSpace(part)
		ip, ipnet, err := net.ParseCIDR(part)
		if err != nil || ip.To4() == nil {
			continue
		}
		return ip.To4(), ipnet, nil
	}
	return nil, nil, fmt.Errorf("в конфигурации нет адреса IPv4")
}

// v4Subnet — подсеть IPv4 конфигурации: "172.16.6.1/24" → "172.16.6.0/24".
func v4Subnet(address string) string {
	_, ipnet, err := parseServerNet(address)
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// serverUsedIPs — занятые адреса подсети сервера (сервер и клиенты).
func serverUsedIPs(t *vpn.Tunnel) map[string]bool {
	used := map[string]bool{}
	if ip, _, err := parseServerNet(t.Address); err == nil {
		used[ip.String()] = true
	}
	for _, p := range t.Peers {
		if ip := firstIP(p.AllowedIPs); ip != "" {
			used[ip] = true
		}
	}
	return used
}

// nextClientIP выбирает первый свободный адрес в подсети сервера
// (без сетевого и широковещательного). extraUsed — доп. занятые адреса
// (например, у клиентов в парковке).
func nextClientIP(t *vpn.Tunnel, extraUsed map[string]bool) (string, error) {
	_, ipnet, err := parseServerNet(t.Address)
	if err != nil {
		return "", err
	}
	ones, bits := ipnet.Mask.Size()
	total := 1 << uint(bits-ones)
	if total < 4 {
		return "", fmt.Errorf("подсеть сервера слишком мала")
	}
	used := serverUsedIPs(t)
	for ip := range extraUsed {
		used[ip] = true
	}
	cur := append(net.IP(nil), ipnet.IP.To4()...)
	for i := 1; i < total-1; i++ {
		incIP(cur)
		if !used[cur.String()] {
			return cur.String(), nil
		}
	}
	return "", fmt.Errorf("в подсети нет свободных адресов")
}

// incIP увеличивает IPv4-адрес на 1.
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			return
		}
	}
}

// parkedIPs — адреса клиентов в парковке (выключенные).
func (s *Server) parkedIPs(kind, id string) map[string]bool {
	out := map[string]bool{}
	for _, mc := range s.vpnServerMeta(kind, id).Clients {
		if mc.Disabled && mc.Peer != nil {
			if ip := firstIP(mc.Peer.AllowedIPs); ip != "" {
				out[ip] = true
			}
		}
	}
	return out
}

// vpnServerMeta возвращает метаданные сервера (читаемую копию).
func (s *Server) vpnServerMeta(kind, id string) config.VPNServerMeta {
	return s.cfg.VPNServers[config.VPNServerKey(kind, id)]
}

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

// buildServerView собирает ответ по серверу: конфиг + состояние + клиенты.
func (s *Server) buildServerView(kind string, t *vpn.Tunnel) vpnServerView {
	meta := s.vpnServerMeta(kind, t.ID)
	st := vpn.Status(kind, t.ID)
	byPub := map[string]vpn.PeerStatus{}
	for _, ps := range st.Peers {
		byPub[ps.PublicKey] = ps
	}

	view := vpnServerView{
		Kind:         kind,
		ID:           t.ID,
		Name:         t.Name,
		Up:           st.Up,
		Boot:         vpn.EnabledAtBoot(kind, t.ID),
		Address:      t.Address,
		ListenPort:   t.ListenPort,
		MTU:          t.MTU,
		EndpointHost: meta.EndpointHost,
		NatMode:      meta.NATModeValue(),
		LANAccess:    append([]string{}, meta.LANAccess...),
		Amnezia:      t.Amnezia,
		Clients:      []vpnClientView{},
	}
	if view.Name == "" {
		view.Name = t.ID
	}
	if view.LANAccess == nil {
		view.LANAccess = []string{}
	}
	now := time.Now().Unix()
	for _, p := range t.Peers {
		ps := byPub[p.PublicKey]
		c := vpnClientView{
			PublicKey:     p.PublicKey,
			Seg:           clientSeg(p.PublicKey),
			AllowedIPs:    p.AllowedIPs,
			Endpoint:      p.Endpoint,
			IP:            firstIP(p.AllowedIPs),
			Online:        ps.LastHandshake > 0 && now-ps.LastHandshake < peerOnlineWindow,
			LastHandshake: ps.LastHandshake,
			Rx:            ps.Rx,
			Tx:            ps.Tx,
		}
		if m, ok := meta.Clients[p.PublicKey]; ok {
			c.Name = m.Name
			c.HasConf = m.PrivateKey != ""
		}
		if c.Name == "" {
			c.Name = shortKey(p.PublicKey)
		}
		view.Rx += ps.Rx
		view.Tx += ps.Tx
		if c.Online {
			view.Online++
		}
		view.Clients = append(view.Clients, c)
	}
	// Клиенты в парковке (выключенные) — без состояния и трафика.
	for pub, m := range meta.Clients {
		if !m.Disabled || m.Peer == nil {
			continue
		}
		c := vpnClientView{
			PublicKey:  pub,
			Seg:        clientSeg(pub),
			Name:       m.Name,
			IP:         firstIP(m.Peer.AllowedIPs),
			AllowedIPs: m.Peer.AllowedIPs,
			Endpoint:   m.Peer.Endpoint,
			Disabled:   true,
			HasConf:    m.PrivateKey != "",
		}
		if c.Name == "" {
			c.Name = shortKey(pub)
		}
		view.Clients = append(view.Clients, c)
	}
	if st.Message != "" && !st.Up {
		view.Message = st.Message
	}
	return view
}

// handleVPNServersList — список серверов VPN (конфиги с ListenPort).
func (s *Server) handleVPNServersList(w http.ResponseWriter, r *http.Request) {
	servers := []vpnServerView{}
	warnings := []string{}
	for _, kind := range []string{vpn.KindWireGuard, vpn.KindAWG} {
		tunnels, err := vpn.List(kind)
		if err != nil {
			continue
		}
		hasServer := false
		for i := range tunnels {
			if tunnels[i].ListenPort <= 0 {
				continue
			}
			hasServer = true
			servers = append(servers, s.buildServerView(kind, &tunnels[i]))
		}
		if hasServer {
			if ok, msg := vpn.Available(kind); !ok {
				warnings = append(warnings, msg)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":  servers,
		"warnings": warnings,
		"wan_ip":   s.wanIP(),
	})
}

// wanIP — внешний IPv4 сервера: адрес интерфейса маршрута по умолчанию,
// а если его нет — адрес первого интерфейса общего NAT. Не зависит от
// того, включён ли общий NAT.
func (s *Server) wanIP() string {
	ifaces, err := s.live.Interfaces(nil)
	if err != nil {
		return ""
	}
	devs := []string{}
	if routes, err := s.live.Routes(); err == nil {
		for _, rt := range routes {
			if (rt.Dst == "default" || rt.Dst == "") && rt.Dev != "" {
				devs = append(devs, rt.Dev)
				break
			}
		}
	}
	if st := s.currentState(); st.NATEnabled && len(st.NATInterfaces) > 0 {
		devs = append(devs, st.NATInterfaces[0])
	}
	for _, dev := range devs {
		for _, iface := range ifaces {
			if iface.Name != dev {
				continue
			}
			for _, a := range iface.Addresses {
				ip := a
				if idx := strings.Index(ip, "/"); idx >= 0 {
					ip = ip[:idx]
				}
				if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
					return ip
				}
			}
		}
	}
	return ""
}

// handleVPNServerCreate — создание сервера VPN (новый конфиг с ListenPort).
func (s *Server) handleVPNServerCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind       string `json:"kind"`
		ID         string `json:"id"`
		Name       string `json:"name"`
		Address    string `json:"address"`
		ListenPort int    `json:"listen_port"`
		MTU        int    `json:"mtu"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validVPNKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	// Конфиг с таким именем уже есть — не затираем (даже клиентский).
	if _, err := vpn.Read(req.Kind, req.ID); err == nil {
		writeError(w, http.StatusConflict, "конфигурация с таким именем уже существует")
		return
	}
	priv, pub, err := vpn.GenerateKeypair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.ListenPort == 0 {
		req.ListenPort = 20000 + rand.Intn(40000)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.ID
	}
	t := &vpn.Tunnel{
		ID:         req.ID,
		Name:       name,
		Address:    strings.TrimSpace(req.Address),
		PrivateKey: priv,
		PublicKey:  pub,
		ListenPort: req.ListenPort,
		MTU:        req.MTU,
	}
	if err := t.Save(req.Kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.create",
		fmt.Sprintf("%s: %s %s :%d", req.Kind, t.ID, t.Address, t.ListenPort))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(req.Kind, t)})
}

// handleVPNServerUpdate — настройки сервера: конфигурация, настройки
// доступа (Endpoint, режим NAT, доступ в LAN) и параметры обфускации.
func (s *Server) handleVPNServerUpdate(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	id := r.PathValue("id")
	if !validVPNKind(kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	var req struct {
		Name         string             `json:"name"`
		Address      string             `json:"address"`
		ListenPort   int                `json:"listen_port"`
		MTU          int                `json:"mtu"`
		EndpointHost string             `json:"endpoint_host"`
		NatMode      string             `json:"nat_mode"`
		LANAccess    *[]string          `json:"lan_access"` // nil — не передано, [] — очистить
		Amnezia      *vpn.AmneziaParams `json:"amnezia"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	host := strings.TrimSpace(req.EndpointHost)
	if strings.ContainsAny(host, " \t\n\r") {
		writeError(w, http.StatusBadRequest, "хост не должен содержать пробелов")
		return
	}
	natMode := req.NatMode
	switch natMode {
	case "", config.VPNNATModeFull, config.VPNNATModeInternet, config.VPNNATModeNone:
	default:
		writeError(w, http.StatusBadRequest, "недопустимый режим NAT: "+natMode)
		return
	}
	// Пустой список («убрали последний сегмент») — очистка, а не
	// «поле не передано»: отличаем по указателю.
	lan := []string(nil)
	if req.LANAccess != nil {
		seen := map[string]bool{}
		for _, sub := range *req.LANAccess {
			_, ipnet, err := net.ParseCIDR(strings.TrimSpace(sub))
			if err != nil || ipnet.IP.To4() == nil {
				writeError(w, http.StatusBadRequest, "некорректная подсеть LAN: "+sub)
				return
			}
			if !seen[ipnet.String()] {
				seen[ipnet.String()] = true
				lan = append(lan, ipnet.String())
			}
		}
	}
	t, err := vpn.Read(kind, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "сервер не найден")
		return
	}
	t.Name = strings.TrimSpace(req.Name)
	if t.Name == "" {
		t.Name = id
	}
	t.Address = strings.TrimSpace(req.Address)
	t.ListenPort = req.ListenPort
	t.MTU = req.MTU
	if req.Amnezia != nil {
		if kind != vpn.KindAWG {
			writeError(w, http.StatusBadRequest, "обфускация — только для AmneziaWG")
			return
		}
		t.Amnezia = req.Amnezia
	}
	if err := t.Save(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	key := config.VPNServerKey(kind, id)
	if s.cfg.VPNServers == nil {
		s.cfg.VPNServers = map[string]config.VPNServerMeta{}
	}
	meta := s.cfg.VPNServers[key]
	meta.EndpointHost = host
	if natMode != "" {
		meta.NatMode = natMode
		meta.Nat = false // устаревшее поле гасим
	}
	if req.LANAccess != nil {
		meta.LANAccess = lan // nil — очистка списка
	}
	s.cfg.VPNServers[key] = meta
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.syncVPNAccess(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyLiveIfUp(kind, id)
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.update",
		fmt.Sprintf("%s: %s :%d nat=%s lan=%s endpoint=%q",
			kind, id, t.ListenPort, meta.NATModeValue(), strings.Join(meta.LANAccess, ","), host))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(kind, t)})
}

// syncVPNAccess пересчитывает NAT-подсети и доступ в LAN всех серверов
// VPN и применяет состояние файрвола.
func (s *Server) syncVPNAccess() error {
	full := map[string]bool{}
	internet := map[string]bool{}
	type lanKey struct{ iface, subnet string }
	lan := map[lanKey]bool{}
	for _, kind := range []string{vpn.KindWireGuard, vpn.KindAWG} {
		tunnels, err := vpn.List(kind)
		if err != nil {
			continue
		}
		for i := range tunnels {
			t := &tunnels[i]
			if t.ListenPort <= 0 {
				continue
			}
			meta := s.vpnServerMeta(kind, t.ID)
			sub := v4Subnet(t.Address)
			switch meta.NATModeValue() {
			case config.VPNNATModeFull:
				if sub != "" {
					full[sub] = true
				}
			case config.VPNNATModeInternet:
				if sub != "" {
					internet[sub] = true
				}
			}
			for _, s := range meta.LANAccess {
				lan[lanKey{t.ID, s}] = true
			}
		}
	}
	newFull := sortedKeys(full)
	newInternet := sortedKeys(internet)
	newLAN := make([]firewall.VPNLANRule, 0, len(lan))
	for k := range lan {
		newLAN = append(newLAN, firewall.VPNLANRule{Iface: k.iface, Subnet: k.subnet})
	}
	sort.Slice(newLAN, func(i, j int) bool {
		if newLAN[i].Iface != newLAN[j].Iface {
			return newLAN[i].Iface < newLAN[j].Iface
		}
		return newLAN[i].Subnet < newLAN[j].Subnet
	})

	st := s.currentState()
	if stringSlicesEqual(st.VPNNAT, newFull) &&
		stringSlicesEqual(st.VPNNATInternet, newInternet) &&
		lanRulesEqual(st.VPNLAN, newLAN) {
		return nil
	}
	st.VPNNAT = newFull
	st.VPNNATInternet = newInternet
	st.VPNLAN = newLAN
	return s.applyState(st)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func lanRulesEqual(a, b []firewall.VPNLANRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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
	s.setVPNClientMeta(kind, id, pub, config.VPNClientMeta{
		Name:       strings.TrimSpace(req.Name),
		PrivateKey: priv,
	})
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
		meta.NATModeValue() != config.VPNNATModeNone, host)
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
func clientConf(t *vpn.Tunnel, peer vpn.Peer, mc config.VPNClientMeta, nat bool, host string) (string, error) {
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
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", mc.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/%d\n", ip, prefix)
	if t.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", t.MTU)
	}
	if a := t.Amnezia; a != nil {
		fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n",
			a.Jc, a.Jmin, a.Jmax, a.S1, a.S2)
		fmt.Fprintf(&b, "H1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n", a.H1, a.H2, a.H3, a.H4)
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
