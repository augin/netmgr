package server

// Серверы VPN: вид для API, создание, настройки, режимы NAT и доступ в LAN.

import (
	"bytes"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/firewall"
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
	Kind          string             `json:"kind"`
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	Up            bool               `json:"up"`
	Boot          bool               `json:"boot"`
	Address       string             `json:"address"`
	ListenPort    int                `json:"listen_port"`
	MTU           int                `json:"mtu"`
	EndpointHost  string             `json:"endpoint_host"`
	NatMode       string             `json:"nat_mode"`
	LANAccess     []string           `json:"lan_access"`
	DomainRouting bool               `json:"domain_routing"`
	Amnezia       *vpn.AmneziaParams `json:"amnezia,omitempty"`
	Rx            uint64             `json:"rx"`
	Tx            uint64             `json:"tx"`
	Online        int                `json:"online"`
	Clients       []vpnClientView    `json:"clients"`
	Message       string             `json:"message,omitempty"`
}

func validVPNKind(kind string) bool {
	return kind == vpn.KindWireGuard || kind == vpn.KindAWG
}

// vpnServerMeta возвращает метаданные сервера (читаемую копию).
func (s *Server) vpnServerMeta(kind, id string) config.VPNServerMeta {
	return s.cfg.VPNServers[config.VPNServerKey(kind, id)]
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
		Kind:          kind,
		ID:            t.ID,
		Name:          t.Name,
		Up:            st.Up,
		Boot:          vpn.EnabledAtBoot(kind, t.ID),
		Address:       t.Address,
		ListenPort:    t.ListenPort,
		MTU:           t.MTU,
		EndpointHost:  meta.EndpointHost,
		NatMode:       meta.NATModeValue(),
		LANAccess:     append([]string{}, meta.LANAccess...),
		DomainRouting: meta.DomainRouting,
		Amnezia:       t.Amnezia,
		Clients:       []vpnClientView{},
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
			Endpoint:      ps.Endpoint,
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
	checked := map[string]bool{}
	for _, e := range vpn.ListAll() {
		if e.Tunnel.ListenPort <= 0 {
			continue
		}
		t := e.Tunnel
		servers = append(servers, s.buildServerView(e.Kind, &t))
		if !checked[e.Kind] {
			checked[e.Kind] = true
			if ok, msg := vpn.Available(e.Kind); !ok {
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
		Kind        string             `json:"kind"`
		ID          string             `json:"id"`
		Name        string             `json:"name"`
		Address     string             `json:"address"`
		ListenPort  int                `json:"listen_port"`
		MTU         int                `json:"mtu"`
		Amnezia     *vpn.AmneziaParams `json:"amnezia"`      // параметры обфускации AWG
		ObfsVersion string             `json:"obfs_version"` // версия генерации (1.0…3.1)
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validVPNKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "недопустимый тип сервера")
		return
	}
	if req.Amnezia != nil && req.Kind != vpn.KindAWG {
		writeError(w, http.StatusBadRequest, "обфускация — только для AmneziaWG")
		return
	}
	if msg := vpn.ValidateAmnezia(req.Amnezia); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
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
	if req.Kind == vpn.KindAWG {
		// Без параметров обфускации AWG-сервер работает как обычный
		// WireGuard, и конфиги клиентов уходят без обфускации.
		// Генерируем выбранную версию (по умолчанию последнюю).
		t.Amnezia = req.Amnezia
		if t.Amnezia == nil {
			gen, err := vpn.GenerateAmneziaVersion(req.ObfsVersion)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			t.Amnezia = gen
		}
	}
	if err := t.Save(req.Kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.SyncVPNAccess(); err != nil {
		writeError(w, http.StatusInternalServerError,
			"сервер создан, но правила доступа не обновлены: "+err.Error())
		return
	}
	if err := s.SyncVPNServerRules(); err != nil {
		writeError(w, http.StatusInternalServerError,
			"сервер создан, но правило файрвола не обновлено: "+err.Error())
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
		Name          string             `json:"name"`
		Address       string             `json:"address"`
		ListenPort    int                `json:"listen_port"`
		MTU           int                `json:"mtu"`
		EndpointHost  string             `json:"endpoint_host"`
		NatMode       string             `json:"nat_mode"`
		LANAccess     *[]string          `json:"lan_access"`     // nil — не передано, [] — очистить
		DomainRouting *bool              `json:"domain_routing"` // nil — не передано
		Amnezia       *vpn.AmneziaParams `json:"amnezia"`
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
	// Маршрутизация по доменам работает через прокси firc: без него
	// DNS клиентов уходил бы в никуда.
	if req.DomainRouting != nil && *req.DomainRouting {
		if s.fircClient == nil || !s.fircClient.Available() {
			writeError(w, http.StatusBadRequest,
				"маршрутизация по доменам требует firc — установите его в разделе «Дополнения»")
			return
		}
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
	// Старый файл — чтобы понять, изменились ли параметры интерфейса
	// (порт, MTU, обфускация): их нельзя применить через syncconf —
	// исчезнувшие ключи (например, 3.1 при переходе на 2.0) он не
	// удаляет, нужен перезапуск интерфейса.
	oldConf, _ := os.ReadFile(filepath.Join(vpn.Dir(kind), id+".conf"))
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
		if msg := vpn.ValidateAmnezia(req.Amnezia); msg != "" {
			writeError(w, http.StatusBadRequest, msg)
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
	if req.DomainRouting != nil {
		meta.DomainRouting = *req.DomainRouting
	}
	s.cfg.VPNServers[key] = meta
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.SyncVPNAccess(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.SyncVPNServerRules(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if bytes.Equal(oldConf, t.Render()) {
		s.applyLiveIfUp(kind, id)
	} else if vpn.Status(kind, id).Up {
		// Перезапуск поднятого сервера: новый конфиг целиком, без
		// остатков старых параметров.
		_, _ = vpn.Down(kind, id)
		if out, err := vpn.Up(kind, id); err != nil {
			log.Printf("vpn server %s/%s: перезапуск после изменения конфига: %v: %s",
				kind, id, err, strings.TrimSpace(out))
		}
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "vpn.server.update",
		fmt.Sprintf("%s: %s :%d nat=%s lan=%s endpoint=%q",
			kind, id, t.ListenPort, meta.NATModeValue(), strings.Join(meta.LANAccess, ","), host))
	writeJSON(w, http.StatusOK, map[string]any{"server": s.buildServerView(kind, t)})
}

// syncVPNAccess пересчитывает NAT-подсети и доступ в LAN всех серверов
// VPN и применяет состояние файрвола.
// SyncVPNAccess пересчитывает NAT-подсети, доступ в LAN и подсети
// серверов VPN и применяет состояние файрвола.
func (s *Server) SyncVPNAccess() error {
	full := map[string]bool{}
	internet := map[string]bool{}
	type lanKey struct{ iface, subnet string }
	lan := map[lanKey]bool{}
	nets := map[string]string{} // интерфейс сервера → его подсеть
	var dnsIfaces []string
	for _, e := range vpn.ListAll() {
		kind := e.Kind
		t := &e.Tunnel
		if t.ListenPort <= 0 {
			continue
		}
		meta := s.vpnServerMeta(kind, t.ID)
		sub := v4Subnet(t.Address)
		if sub != "" {
			nets[t.ID] = sub
		}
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
		if meta.DomainRouting {
			dnsIfaces = append(dnsIfaces, t.ID)
		}
	}
	sort.Strings(dnsIfaces)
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

	newNets := make([]firewall.VPNServerNet, 0, len(nets))
	for iface, subnet := range nets {
		newNets = append(newNets, firewall.VPNServerNet{Iface: iface, Subnet: subnet})
	}
	sort.Slice(newNets, func(i, j int) bool { return newNets[i].Iface < newNets[j].Iface })

	st := s.currentState()
	if stringSlicesEqual(st.VPNNAT, newFull) &&
		stringSlicesEqual(st.VPNNATInternet, newInternet) &&
		lanRulesEqual(st.VPNLAN, newLAN) &&
		vpnNetsEqual(st.VPNServers, newNets) &&
		stringSlicesEqual(st.VPNDNSIfaces, dnsIfaces) {
		return nil
	}
	st.VPNNAT = newFull
	st.VPNNATInternet = newInternet
	st.VPNLAN = newLAN
	st.VPNServers = newNets
	st.VPNDNSIfaces = dnsIfaces
	return s.applyState(st)
}

// vpnNetsEqual сравнивает списки подсетей серверов VPN.
func vpnNetsEqual(a, b []firewall.VPNServerNet) bool {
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

// handleAWGObfsGenerate — генерация параметров обфускации AWG выбранной
// версии (1.0, 1.5, 2.0, 3.0, 3.1; пусто — последняя) для формы сервера.
func (s *Server) handleAWGObfsGenerate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := vpn.GenerateAmneziaVersion(req.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"amnezia": a})
}
