package server

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/firewall"
	"netmgr/internal/netif"
	"netmgr/internal/sysctlx"
	"netmgr/internal/sysinfo"
)

// --- аутентификация ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := auth.ClientIP(r)
	sess, err := s.sessions.Login(req.Username, req.Password, ip)
	if err != nil {
		var rl *auth.RateLimitedError
		if ok := asRateLimited(err, &rl); ok {
			s.audit.Log(req.Username, ip, "auth.locked", rl.Error())
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":       fmt.Sprintf("слишком много попыток, повторите через %s", rl.Wait),
				"retry_after": rl.Wait.Seconds(),
			})
			return
		}
		s.audit.Log(req.Username, ip, "auth.failed", "неверные учётные данные")
		writeError(w, http.StatusUnauthorized, "неверное имя пользователя или пароль")
		return
	}
	auth.SetCookie(w, sess.Token, time.Duration(s.cfg.SessionTTLHours)*time.Hour)
	s.audit.Log(sess.User, ip, "auth.login", "вход выполнен")
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       sess.User,
		"csrf_token": sess.CSRF,
	})
}

func asRateLimited(err error, target **auth.RateLimitedError) bool {
	if rl, ok := err.(*auth.RateLimitedError); ok {
		*target = rl
		return true
	}
	return false
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "auth.logout", "выход выполнен")
	s.sessions.Revoke(auth.TokenFromRequest(r))
	auth.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessions.SessionFromRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       sess.User,
		"csrf_token": sess.CSRF,
		"ttl_hours":  s.cfg.SessionTTLHours,
		"version":    Version,
	})
}

func (s *Server) currentUser(r *http.Request) string {
	if sess, err := s.sessions.SessionFromRequest(r); err == nil {
		return sess.User
	}
	return "-"
}

// --- обзор ---

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ifaces, err := s.live.Interfaces(nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.withLabels(ifaces)
	ifaces = hideLoopback(ifaces)
	routes, err := s.live.Routes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	forwarding, err := sysctlx.Forwarding()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := s.currentState()

	up := 0
	for _, iface := range ifaces {
		if iface.Up {
			up++
		}
	}
	hostname, _ := os.Hostname()

	// Сведения о системе (карточка «О системе»).
	uptime, _ := sysinfo.Uptime()
	load1, load5, load15, _ := sysinfo.Load()
	memTotal, memAvailable, _ := sysinfo.Memory()
	prettyOS, kernel := sysinfo.OS()

	writeJSON(w, http.StatusOK, map[string]any{
		"hostname":        hostname,
		"uptime_seconds":  int(uptime),
		"interfaces":      ifaces,
		"vpn_interfaces":  vpnInterfaceNames(ifaces),
		"interfaces_up":   up,
		"interfaces_all":  len(ifaces),
		"routes":          routes,
		"forwarding":      forwarding,
		"nat_enabled":     state.NATEnabled,
		"nat_interfaces":  state.NATInterfaces,
		"port_forwards":   len(state.PortForwards),
		"forwards_active": countActive(state.PortForwards),
		"pending_jobs":    s.jobViews(),
		"version":         Version,
		"system": map[string]any{
			"hostname":       hostname,
			"os":             prettyOS,
			"kernel":         kernel,
			"version":        Version,
			"uptime_seconds": int(uptime),
			"load1":          load1,
			"load5":          load5,
			"load15":         load15,
			"mem_total":      memTotal,
			"mem_available":  memAvailable,
		},
		"internet": s.internetInfo(routes, ifaces),
	})
}

// handleIPv6Get возвращает состояние IPv6.
func (s *Server) handleIPv6Get(w http.ResponseWriter, r *http.Request) {
	supported := sysctlx.IPv6Supported()
	enabled := false
	if supported {
		var err error
		if enabled, err = sysctlx.IPv6Enabled(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":   enabled,
		"supported": supported,
	})
}

// handleIPv6Set включает или отключает IPv6 на всех интерфейсах.
func (s *Server) handleIPv6Set(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !sysctlx.IPv6Supported() {
		writeError(w, http.StatusInternalServerError, "IPv6 не поддерживается ядром")
		return
	}
	if err := sysctlx.SetIPv6(req.Enabled, s.cfg.SysctlFile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "ipv6.set",
		fmt.Sprintf("enabled=%v", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled})
}

// handleTraffic возвращает счётчики трафика интерфейсов и системные метрики
// для графиков на странице «Мониторинг» (опрашивается периодически).
func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	ifaces, err := s.live.Interfaces(nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.withLabels(ifaces)
	ifaces = hideLoopback(ifaces)

	list := make([]map[string]any, 0, len(ifaces))
	for _, iface := range ifaces {
		stats, err := sysinfo.GetNetStats(iface.Name)
		if err != nil {
			continue
		}
		list = append(list, map[string]any{
			"name":       iface.Name,
			"label":      iface.Label,
			"up":         iface.Up,
			"state":      iface.State,
			"mac":        iface.MAC,
			"mtu":        iface.MTU,
			"addresses":  iface.Addresses,
			"speed":      stats.Speed,
			"rx_bytes":   stats.RxBytes,
			"tx_bytes":   stats.TxBytes,
			"rx_packets": stats.RxPackets,
			"tx_packets": stats.TxPackets,
			"rx_errors":  stats.RxErrors,
			"tx_errors":  stats.TxErrors,
			"rx_dropped": stats.RxDropped,
			"tx_dropped": stats.TxDropped,
		})
	}

	resp := map[string]any{"interfaces": list}
	// История замеров — чтобы графики после перезагрузки страницы
	// продолжались, а не начинались с нуля.
	resp["samples"] = s.traffic.snapshot()
	if total, idle, err := sysinfo.CPU(); err == nil {
		resp["cpu"] = map[string]any{"total": total, "idle": idle}
	}
	if memTotal, memAvailable, err := sysinfo.Memory(); err == nil {
		resp["mem"] = map[string]any{"total": memTotal, "available": memAvailable}
	}
	if count, max, err := sysinfo.Conntrack(); err == nil {
		resp["conntrack"] = map[string]any{"count": count, "max": max}
	}
	writeJSON(w, http.StatusOK, resp)
}

// internetInfo собирает сведения для карточки «Интернет»: интерфейс
// с маршрутом по умолчанию (или помеченный названием WAN), адреса,
// шлюз, DNS и счётчики трафика.
func (s *Server) internetInfo(routes []netif.Route, ifaces []netif.Interface) map[string]any {
	dev := ""
	gateway := ""
	for _, r := range routes {
		if r.Dst == "default" || r.Dst == "" {
			dev = r.Dev
			gateway = r.Gateway
			break
		}
	}
	if dev == "" {
		for _, iface := range ifaces {
			if strings.EqualFold(iface.Label, "WAN") {
				dev = iface.Name
				break
			}
		}
	}
	if dev == "" {
		return nil
	}

	info := map[string]any{
		"interface": dev,
		"label":     s.cfg.InterfaceLabels[dev],
		"gateway":   gateway,
		"dns":       sysinfo.DNSServers(),
	}
	for _, iface := range ifaces {
		if iface.Name != dev {
			continue
		}
		info["up"] = iface.Up
		info["state"] = iface.State
		info["addresses"] = iface.Addresses
	}
	if stats, err := sysinfo.GetNetStats(dev); err == nil {
		info["rx_bytes"] = stats.RxBytes
		info["tx_bytes"] = stats.TxBytes
		info["speed"] = stats.Speed
	}
	return info
}

func countActive(forwards []firewall.PortForward) int {
	n := 0
	for _, f := range forwards {
		if f.Enabled {
			n++
		}
	}
	return n
}

// --- интерфейсы ---

func (s *Server) loadConfigFile() (*netif.File, error) {
	data, err := os.ReadFile(s.cfg.InterfacesFile)
	if err != nil {
		return nil, fmt.Errorf("чтение %s: %w", s.cfg.InterfacesFile, err)
	}
	return netif.Parse(data)
}

// handleRoutingTable возвращает живую таблицу маршрутизации ядра
// (IPv4 и IPv6) — карточка «Маршруты» на вкладке маршрутизации.
func (s *Server) handleRoutingTable(w http.ResponseWriter, r *http.Request) {
	routes, err := s.live.Routes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	file, err := s.loadConfigFile()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ifaces, err := s.live.Interfaces(file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.withLabels(ifaces)
	ifaces = hideLoopback(ifaces)

	// Конфигурации, для которых нет живого интерфейса (удалённое оборудование).
	liveNames := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		liveNames[iface.Name] = true
	}
	orphans := []netif.IfaceConfig{}
	for _, stanza := range file.List() {
		if !liveNames[stanza.Name] && stanza.Name != "lo" {
			orphans = append(orphans, netif.ToConfig(stanza))
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces":     ifaces,
		"vpn_interfaces": vpnInterfaceNames(ifaces),
		"orphan_configs": orphans,
		"labels":         s.cfg.InterfaceLabels,
		"file":           string(file.Render()),
		"file_path":      s.cfg.InterfacesFile,
		"pending_jobs":   s.jobViews(),
	})
}

// withLabels проставляет интерфейсам человекочитаемые названия из конфигурации.
func (s *Server) withLabels(ifaces []netif.Interface) {
	for i := range ifaces {
		if label := s.cfg.InterfaceLabels[ifaces[i].Name]; label != "" {
			ifaces[i].Label = label
		}
	}
}

// hideLoopback убирает loopback из списков: интерфейс lo не настраивается
// через панель и не интересен администратору.
func hideLoopback(ifaces []netif.Interface) []netif.Interface {
	out := make([]netif.Interface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name == "lo" {
			continue
		}
		out = append(out, iface)
	}
	return out
}

// handleLabelsGet возвращает названия интерфейсов.
func (s *Server) handleLabelsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"labels": s.cfg.InterfaceLabels})
}

// handleLabelsPut сохраняет названия интерфейсов (полная замена набора).
func (s *Server) handleLabelsPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Labels map[string]string `json:"labels"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.ValidateInterfaceLabels(req.Labels); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Labels == nil {
		req.Labels = map[string]string{}
	}
	s.cfg.InterfaceLabels = req.Labels
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "labels.set", fmt.Sprintf("%v", req.Labels))
	writeJSON(w, http.StatusOK, map[string]any{"labels": s.cfg.InterfaceLabels})
}

func (s *Server) handleInterfaceGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	file, err := s.loadConfigFile()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stanza := file.Get(name, "inet")
	if stanza == nil {
		stanza = file.Get(name, "inet6")
	}
	if stanza == nil {
		writeError(w, http.StatusNotFound, "интерфейс не описан в конфигурации")
		return
	}
	writeJSON(w, http.StatusOK, netif.ToConfig(stanza))
}

func (s *Server) handleInterfaceSave(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var cfg netif.IfaceConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg.Name = name

	file, err := s.loadConfigFile()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Метод настройки необязателен: подбираем из прежней конфигурации,
	// чтобы он оказался заполнен и в файле, и в журнале аудита.
	file.ResolveMethod(&cfg)
	if err := file.Set(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Резервная копия перед записью — чтобы любое изменение можно было откатить.
	if orig, err := os.ReadFile(s.cfg.InterfacesFile); err == nil {
		s.applier.Backup(orig)
	}
	if err := os.WriteFile(s.cfg.InterfacesFile, file.Render(), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("запись конфигурации: %v", err))
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "interfaces.save",
		fmt.Sprintf("%s: %s %s %s", name, cfg.Family, cfg.Method, cfg.Address))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleInterfaceApply(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var cfg netif.IfaceConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg.Name = name

	if cfg.Method == "" {
		// Без тела конфигурации — просто перезапуск интерфейса как есть.
		file, err := s.loadConfigFile()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		stanza := file.Get(name, "inet")
		if stanza == nil {
			stanza = file.Get(name, "inet6")
		}
		if stanza == nil {
			writeError(w, http.StatusBadRequest, "интерфейс не описан в конфигурации")
			return
		}
		cfg = netif.ToConfig(stanza)
	}

	result, err := s.applier.Set(cfg)
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "interfaces.apply",
		fmt.Sprintf("%s: %s", name, oneLineSummary(result)))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":          err.Error(),
			"output":         result.Output,
			"reverted":       result.Reverted,
			"job":            ifaceJobView(result.Job),
			"revert_seconds": s.cfg.RevertSeconds,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":            ifaceJobView(result.Job),
		"output":         result.Output,
		"revert_seconds": result.RevertSec,
	})
}

// ifaceJobView приводит задачу применения сетевых настроек к общему виду.
func ifaceJobView(j *netif.Job) *jobView {
	if j == nil {
		return nil
	}
	return &jobView{
		ID: j.ID, Kind: "interface", Target: j.Iface,
		CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status,
	}
}

func oneLineSummary(res *netif.ApplyResult) string {
	if res == nil {
		return "-"
	}
	if res.Reverted {
		return "откат: " + res.Output
	}
	return fmt.Sprintf("применено, автоскат через %d с", res.RevertSec)
}

func (s *Server) handleJobConfirm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var job jobView
	if strings.HasPrefix(id, "fw-") {
		j, err := s.guard.Confirm(id)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		job = jobView{ID: j.ID, Kind: "firewall", Target: j.Name,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status}
	} else {
		j, err := s.applier.Confirm(id)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		job = jobView{ID: j.ID, Kind: "interface", Target: j.Iface,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status}
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "jobs.confirm", job.Target)
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleJobRevert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var job jobView
	if strings.HasPrefix(id, "fw-") {
		j, err := s.guard.Revert(id)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		job = jobView{ID: j.ID, Kind: "firewall", Target: j.Name,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status}
	} else {
		j, err := s.applier.Revert(id)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		job = jobView{ID: j.ID, Kind: "interface", Target: j.Iface,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status}
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "jobs.revert", job.Target)
	writeJSON(w, http.StatusOK, job)
}

// --- файрвол ---

func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request) {
	state := s.currentState()
	forwarding, err := sysctlx.Forwarding()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"forwarding":     forwarding,
		"nat_enabled":    state.NATEnabled,
		"nat_interfaces": state.NATInterfaces,
		"port_forwards":  state.PortForwards,
		"rendered_rules": firewall.RenderState(&state),
		"sysctl_file":    s.cfg.SysctlFile,
		"table":          "inet netmgr",
	})
}

// baseFilterRules — описание базовых правил, которые всегда присутствуют
// в цепочках (показываются в интерфейсе как справочная информация).
var baseFilterRules = []map[string]string{
	{
		"title":  "Состояние соединений",
		"detail": "ct state established,related accept — пропускаются ответы на уже разрешённые соединения; ct state invalid drop — некорректные пакеты отбрасываются",
	},
	{
		"title":  "Локальный интерфейс",
		"detail": "iifname \"lo\" accept и oifname \"lo\" accept — трафик между процессами самого сервера",
	},
	{
		"title":  "DHCP-клиент",
		"detail": "udp sport 67 dport 68 accept — получение адреса по DHCP не блокируется даже при политике drop",
	},
	{
		"title":  "ICMPv6 (обязательные для IPv6)",
		"detail": "nd-router-solicit/advert, nd-neighbor-solicit/advert, nd-redirect, packet-too-big, time-exceeded, param-problem — без них IPv6 перестаёт работать",
	},
	{
		"title":  "Проброшенные порты",
		"detail": "правила проброса портов добавляют ct status dnat … accept до ваших правил — транзит к проброшенным хостам не блокируется вашими правилами forward",
	},
}

func (s *Server) handleFilterGet(w http.ResponseWriter, r *http.Request) {
	state := s.currentState()
	writeJSON(w, http.StatusOK, map[string]any{
		"filter":         state.Filter,
		"base_rules":     baseFilterRules,
		"rendered_rules": firewall.RenderState(&state),
		"revert_seconds": s.cfg.RevertSeconds,
	})
}

func (s *Server) handleFilterPut(w http.ResponseWriter, r *http.Request) {
	var filter firewall.FilterState
	if err := decodeJSON(r, &filter); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Новым правилам выдаём идентификаторы.
	for i := range filter.Rules {
		if filter.Rules[i].ID == "" {
			filter.Rules[i].ID = firewall.NewFilterRuleID()
		}
	}
	if err := filter.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.currentState()
	next := prev
	next.Filter = filter

	if _, err := s.fw.Apply(&next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := firewall.SaveState(s.cfg.StateFile, &next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	*s.state = next
	s.mu.Unlock()

	// Защита от блокировки доступа: если правила не подтвердить,
	// они будут автоматически отменены.
	job := s.guard.Arm("правила межсетевого экрана", &prev)

	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firewall.filter.apply",
		fmt.Sprintf("правил: %d; политики input=%s forward=%s output=%s",
			len(filter.Rules), filter.InputPolicy, filter.ForwardPolicy, filter.OutputPolicy))

	writeJSON(w, http.StatusOK, map[string]any{
		"job": jobView{
			ID: job.ID, Kind: "firewall", Target: job.Name,
			CreatedAt: job.CreatedAt, ExpiresAt: job.ExpiresAt, Status: job.Status,
		},
		"revert_seconds": s.cfg.RevertSeconds,
		"filter":         next.Filter,
	})
}

func (s *Server) handleForwarding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.syncForwarding(req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := s.currentState()
	state.Forwarding = req.Enabled
	if err := firewall.SaveState(s.cfg.StateFile, &state); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	*s.state = state
	s.mu.Unlock()

	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "forwarding.set",
		fmt.Sprintf("net.ipv4.ip_forward=%v", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]bool{"forwarding": req.Enabled})
}

func (s *Server) handleNAT(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled    bool     `json:"enabled"`
		Interfaces []string `json:"interfaces"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := firewall.ValidateNAT(req.Enabled, req.Interfaces); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	state := s.currentState()
	state.NATEnabled = req.Enabled
	state.NATInterfaces = req.Interfaces
	if err := s.applyState(state); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "nat.set",
		fmt.Sprintf("enabled=%v interfaces=%s", req.Enabled, strings.Join(req.Interfaces, ",")))
	writeJSON(w, http.StatusOK, map[string]any{
		"nat_enabled":    state.NATEnabled,
		"nat_interfaces": state.NATInterfaces,
	})
}

func (s *Server) handlePortForwards(w http.ResponseWriter, r *http.Request) {
	state := s.currentState()
	writeJSON(w, http.StatusOK, map[string]any{"port_forwards": state.PortForwards})
}

func (s *Server) handlePortForwardCreate(w http.ResponseWriter, r *http.Request) {
	var pf firewall.PortForward
	if err := decodeJSON(r, &pf); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pf.ID = firewall.NewPortForwardID()
	pf.CreatedAt = time.Now()
	if err := pf.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	state := s.currentState()
	if err := state.CheckConflicts(pf); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	state.PortForwards = append(state.PortForwards, pf)
	if err := s.applyState(state); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "portforward.create",
		fmt.Sprintf("%s: %s %d -> %s:%d", pf.Name, pf.Protocol, pf.ExternalPort, pf.TargetIP, pf.TargetPort))
	writeJSON(w, http.StatusOK, pf)
}

func (s *Server) handlePortForwardUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req firewall.PortForward
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ID = id

	state := s.currentState()
	existing := state.Find(id)
	if existing == nil {
		writeError(w, http.StatusNotFound, "правило не найдено")
		return
	}
	req.CreatedAt = existing.CreatedAt
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := state.CheckConflicts(req); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	*existing = req
	if err := s.applyState(state); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "portforward.update",
		fmt.Sprintf("%s: %s %d -> %s:%d", req.Name, req.Protocol, req.ExternalPort, req.TargetIP, req.TargetPort))
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handlePortForwardDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	state := s.currentState()
	pf := state.Find(id)
	if pf == nil {
		writeError(w, http.StatusNotFound, "правило не найдено")
		return
	}
	deleted := *pf
	state.Delete(id)
	if err := s.applyState(state); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "portforward.delete",
		fmt.Sprintf("%s: %s %d", deleted.Name, deleted.Protocol, deleted.ExternalPort))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNFT(w http.ResponseWriter, r *http.Request) {
	state := s.currentState()
	liveRules, err := s.fw.Dump()
	if err != nil {
		liveRules = "# таблица ещё не создана: " + err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rendered":   firewall.RenderState(&state),
		"live":       liveRules,
		"rules_file": s.cfg.RulesFile,
	})
}

// --- пароль и журнал ---

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := auth.ClientIP(r)
	user := s.currentUser(r)
	if !auth.VerifyPassword(req.Current, s.cfg.PasswordHash) {
		s.audit.Log(user, ip, "password.failed", "неверный текущий пароль")
		writeError(w, http.StatusUnauthorized, "текущий пароль указан неверно")
		return
	}
	if len(req.New) < 12 {
		writeError(w, http.StatusBadRequest, "новый пароль должен содержать не менее 12 символов")
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.cfg.PasswordHash = hash
	if err := s.saveConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.sessions.SetCredentials(s.cfg.Username, hash)
	s.audit.Log(user, ip, "password.change", "пароль изменён")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// saveConfig сохраняет конфигурацию службы на диск.
func (s *Server) saveConfig() error {
	return config.Save(s.cfgPath, s.cfg)
}

// handleInterfaceDelete удаляет описание интерфейса из файла конфигурации.
func (s *Server) handleInterfaceDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	family := r.PathValue("family")

	file, err := s.loadConfigFile()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !file.Delete(name, family) {
		writeError(w, http.StatusNotFound, "описание интерфейса не найдено")
		return
	}
	if orig, err := os.ReadFile(s.cfg.InterfacesFile); err == nil {
		s.applier.Backup(orig)
	}
	if err := os.WriteFile(s.cfg.InterfacesFile, file.Render(), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("запись конфигурации: %v", err))
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "interfaces.delete",
		fmt.Sprintf("%s (%s)", name, family))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	lines, err := s.audit.Tail(300)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": lines})
}
