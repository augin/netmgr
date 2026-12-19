// Package server: HTTP(S) интерфейс netmgr.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"netmgr/internal/addons"
	"netmgr/internal/audit"
	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/conntrack"
	"netmgr/internal/dnsresolve"
	"netmgr/internal/firc"
	"netmgr/internal/firewall"
	"netmgr/internal/netif"
	"netmgr/internal/sysctlx"
	"netmgr/internal/tlscert"
	"netmgr/internal/warp"
)

// Server — HTTP-служба панели управления.
type Server struct {
	cfgPath  string
	cfg      *config.Config
	sessions *auth.Manager
	live     *netif.Live
	applier  *netif.Applier
	fw       *firewall.Engine
	guard    *firewall.Guard
	addons   *addons.Manager
	audit    *audit.Logger
	started  time.Time

	reloader     *certReloader
	challengesMu sync.Mutex
	challenges   map[string]string
	resolver     *dnsresolve.Resolver
	fircClient   *firc.Client
	// warpScanner — сканер эндпоинтов WARP (вкладка WARP).
	warpScanner *warp.Scanner
	// warpAutopilot — сторож профилей автопилота WARP.
	warpAutopilot *warp.Autopilot
	// monitorSnapshot — снимок потоков conntrack для мониторинга групп;
	// в тестах подменяется.
	monitorSnapshot func() ([]conntrack.Flow, error)
	// fircResolve — DNS-запрос через прокси firc; в тестах подменяется.
	fircResolve func(name string) (int, error)
	// traffic — буфер замеров для графиков «Мониторинга».
	traffic *trafficHistory

	mu    sync.Mutex
	state *firewall.State
}

// jobView — единое представление задачи применения настроек для API.
type jobView struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`   // interface | firewall
	Target    string    `json:"target"` // имя интерфейса или описание набора правил
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"` // pending | confirmed | reverted
}

// Version — версия приложения (устанавливается из main).
var Version = "dev"

// New создаёт сервер.
func New(cfgPath string, cfg *config.Config, state *firewall.State, logger *audit.Logger) *Server {
	s := &Server{
		cfgPath:  cfgPath,
		cfg:      cfg,
		sessions: auth.NewManager(time.Duration(cfg.SessionTTLHours) * time.Hour),
		live:     &netif.Live{IPBinary: cfg.IPBinary},
		applier: &netif.Applier{
			InterfacesFile: cfg.InterfacesFile,
			BackupDir:      cfg.BackupDir,
			RevertSeconds:  cfg.RevertSeconds,
			IPBinary:       cfg.IPBinary,
		},
		fw: &firewall.Engine{
			NFTBinary: cfg.NFTBinary,
			RulesFile: cfg.RulesFile,
		},
		addons:          &addons.Manager{},
		resolver:        dnsresolve.New(log.Printf),
		fircClient:      firc.New(firc.DefaultSocket),
		monitorSnapshot: conntrack.Snapshot,
		warpScanner:     warp.NewScanner(),
		warpAutopilot:   warp.NewAutopilot(),
		fircResolve:     fircResolveDefault,
		audit:           logger,
		state:           state,
		started:         time.Now(),
		reloader:        &certReloader{},
		challenges:      map[string]string{},
	}
	s.sessions.SetCredentials(cfg.Username, cfg.PasswordHash)
	s.traffic = newTrafficHistory(s.live)
	s.applier.OnChange = func(action, detail string) {
		s.audit.Log("system", "-", action, detail)
	}
	s.guard = &firewall.Guard{
		RevertSeconds: cfg.RevertSeconds,
		Apply: func(st *firewall.State) (string, error) {
			out, err := s.fw.Apply(st)
			if err != nil {
				return out, err
			}
			if err := firewall.SaveState(s.cfg.StateFile, st); err != nil {
				return out, err
			}
			s.mu.Lock()
			*s.state = *st
			s.mu.Unlock()
			return out, nil
		},
		OnChange: func(action, detail string) {
			s.audit.Log("system", "-", action, detail)
		},
	}
	return s
}

// jobViews возвращает все задачи применения (интерфейсы и файрвол).
func (s *Server) jobViews() []jobView {
	out := []jobView{}
	for _, j := range s.applier.Jobs() {
		out = append(out, jobView{
			ID: j.ID, Kind: "interface", Target: j.Iface,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status,
		})
	}
	for _, j := range s.guard.Jobs() {
		out = append(out, jobView{
			ID: j.ID, Kind: "firewall", Target: j.Name,
			CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt, Status: j.Status,
		})
	}
	return out
}

// findJob возвращает задачу по идентификатору независимо от её типа.
func (s *Server) findJob(id string) (jobView, bool) {
	for _, j := range s.jobViews() {
		if j.ID == id {
			return j, true
		}
	}
	return jobView{}, false
}

// Run запускает HTTP- и HTTPS-слушатели и дожидается сигнала завершения.
func (s *Server) Run() error {
	if err := s.cfg.EnsureDirs(); err != nil {
		return err
	}
	handler := s.Handler()

	errCh := make(chan error, 2)
	var httpSrv, httpsSrv *http.Server

	if s.cfg.ListenHTTP != "" {
		httpSrv = &http.Server{
			Addr:              s.cfg.ListenHTTP,
			Handler:           s.httpHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("HTTP-слушатель %s (редирект на HTTPS, проверки ACME)", s.cfg.ListenHTTP)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("http: %w", err)
			}
		}()
	}

	if s.cfg.ListenHTTPS != "" {
		// Самоподписанный сертификат — режим по умолчанию и запасной вариант.
		if err := tlscert.Ensure(s.cfg.TLSCert, s.cfg.TLSKey); err != nil {
			return err
		}
		certPath, keyPath := s.cfg.ActiveTLS()
		if err := s.reloader.Load(certPath, keyPath); err != nil {
			log.Printf("внимание: не удалось загрузить %s: %v", certPath, err)
			log.Printf("используется самоподписанный сертификат %s", s.cfg.TLSCert)
			if err := s.reloader.Load(s.cfg.TLSCert, s.cfg.TLSKey); err != nil {
				return err
			}
		}
		httpsSrv = &http.Server{
			Addr:              s.cfg.ListenHTTPS,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: s.reloader.GetCertificate,
			},
		}
		go func() {
			log.Printf("HTTPS-слушатель %s", s.cfg.ListenHTTPS)
			if err := httpsSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("https: %w", err)
			}
		}()
	}

	// Автопилот WARP: фоновые сторожа профилей.
	autoCtx, autoCancel := context.WithCancel(context.Background())
	s.warpAutopilot.Start(autoCtx)
	defer func() {
		autoCancel()
		s.warpAutopilot.Stop()
	}()

	stop := make(chan struct{})
	go s.sessions.PurgePeriodically(stop)
	go s.tlsRenewLoop(stop)
	go s.trafficLoop(stop)

	// Глобальные DNS: форвардер DoT и /etc/resolv.conf.
	if err := s.applyDNS(s.currentState().DNS); err != nil {
		log.Printf("внимание: не удалось применить DNS-настройки: %v", err)
	}
	defer s.resolver.Stop()
	// ProtonVPN через WARP: восстановить host-маршрут к серверу Proton.
	s.reapplyProtonRoute()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		close(stop)
		return err
	case sig := <-sigCh:
		log.Printf("получен сигнал %s, завершение работы", sig)
	}

	close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(ctx)
	}
	if httpsSrv != nil {
		_ = httpsSrv.Shutdown(ctx)
	}
	return nil
}

// Handler собирает маршруты и middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Статика и страница входа доступны без авторизации.
	mux.Handle("GET /static/", http.StripPrefix("/static/", noCache(http.FileServer(http.FS(StaticFiles())))))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// API: вход.
	mux.HandleFunc("POST /api/login", s.handleLogin)

	// API: требуется авторизация.
	authed := func(h http.HandlerFunc) http.Handler { return s.requireAuth(h) }
	mux.Handle("POST /api/logout", authed(s.handleLogout))
	mux.Handle("GET /api/session", authed(s.handleSession))
	mux.Handle("GET /api/overview", authed(s.handleOverview))
	mux.Handle("GET /api/interfaces", authed(s.handleInterfaces))
	mux.Handle("GET /api/labels", authed(s.handleLabelsGet))
	mux.Handle("PUT /api/labels", authed(s.handleLabelsPut))
	mux.Handle("GET /api/tls", authed(s.handleTLSGet))
	mux.Handle("PUT /api/tls", authed(s.handleTLSPut))
	mux.Handle("POST /api/tls/issue", authed(s.handleTLSIssue))
	mux.Handle("GET /api/vpn/{kind}", authed(s.handleVPNList))
	mux.Handle("POST /api/vpn/{kind}", authed(s.handleVPNCreate))
	mux.Handle("POST /api/vpn/{kind}/keygen", authed(s.handleVPNKeygen))
	mux.Handle("POST /api/vpn/{kind}/parse", authed(s.handleVPNParse))
	mux.Handle("PUT /api/vpn/{kind}/{id}", authed(s.handleVPNUpdate))
	mux.Handle("DELETE /api/vpn/{kind}/{id}", authed(s.handleVPNDelete))
	mux.Handle("POST /api/vpn/{kind}/{id}/up", authed(s.handleVPNUp))
	mux.Handle("POST /api/vpn/{kind}/{id}/down", authed(s.handleVPNDown))
	mux.Handle("POST /api/vpn/{kind}/{id}/check", authed(s.handleVPNConnectivity))
	mux.Handle("POST /api/vpn/awg/obfs/generate", authed(s.handleAWGObfsGenerate))
	mux.Handle("GET /api/vpn-servers", authed(s.handleVPNServersList))
	mux.Handle("POST /api/vpn-servers", authed(s.handleVPNServerCreate))
	mux.Handle("PUT /api/vpn-servers/{kind}/{id}", authed(s.handleVPNServerUpdate))
	mux.Handle("POST /api/vpn-servers/{kind}/{id}/clients", authed(s.handleVPNClientCreate))
	mux.Handle("PUT /api/vpn-servers/{kind}/{id}/clients/{pub}", authed(s.handleVPNClientUpdate))
	mux.Handle("DELETE /api/vpn-servers/{kind}/{id}/clients/{pub}", authed(s.handleVPNClientDelete))
	mux.Handle("GET /api/vpn-servers/{kind}/{id}/clients/{pub}/conf", authed(s.handleVPNClientConf))
	mux.Handle("GET /api/vpn-servers/{kind}/{id}/clients/{pub}/qr", authed(s.handleVPNClientQR))
	// WARP (Cloudflare): учётная запись и конфигурация клиента.
	mux.Handle("GET /api/warp/account", authed(s.handleWarpAccountGet))
	mux.Handle("POST /api/warp/account", authed(s.handleWarpAccountPost))
	mux.Handle("DELETE /api/warp/account", authed(s.handleWarpAccountDelete))
	mux.Handle("GET /api/warp/conf", authed(s.handleWarpConf))
	mux.Handle("PUT /api/warp/account", authed(s.handleWarpAccountUpdate))
	mux.Handle("GET /api/warp/scan", authed(s.handleWarpScanGet))
	mux.Handle("POST /api/warp/scan", authed(s.handleWarpScanStart))
	mux.Handle("POST /api/warp/scan/stop", authed(s.handleWarpScanStop))
	mux.Handle("POST /api/warp/account/license", authed(s.handleWarpLicense))
	mux.Handle("POST /api/warp/account/rotate", authed(s.handleWarpRotate))
	mux.Handle("GET /api/warp/findjunk", authed(s.handleWarpFJGet))
	mux.Handle("POST /api/warp/findjunk", authed(s.handleWarpFJStart))
	mux.Handle("POST /api/warp/findjunk/stop", authed(s.handleWarpFJStop))
	mux.Handle("POST /api/warp/tunnel", authed(s.handleWarpTunnelCreate))
	mux.Handle("POST /api/warp/tunnel/swap", authed(s.handleWarpTunnelSwap))
	mux.Handle("GET /api/warp/autopilot", authed(s.handleWarpAPGet))
	mux.Handle("PUT /api/warp/autopilot", authed(s.handleWarpAPPut))
	mux.Handle("POST /api/warp/autopilot/stats/reset", authed(s.handleWarpAPStatsReset))
	mux.Handle("DELETE /api/warp/autopilot/history", authed(s.handleWarpAPHistoryClear))
	// ProtonVPN.
	mux.Handle("GET /api/proton", authed(s.handleProtonGet))
	mux.Handle("POST /api/proton/connect", authed(s.handleProtonConnect))
	mux.Handle("POST /api/proton/import", authed(s.handleProtonImport))
	mux.Handle("POST /api/proton/refresh", authed(s.handleProtonRefresh))
	mux.Handle("POST /api/proton/ping", authed(s.handleProtonPing))
	mux.Handle("POST /api/proton/delete", authed(s.handleProtonDelete))
	mux.Handle("POST /api/proton/tunnel", authed(s.handleProtonTunnel))
	mux.Handle("GET /api/addons", authed(s.handleAddonsList))
	mux.Handle("POST /api/addons/check-updates", authed(s.handleAddonsCheckUpdates))
	mux.Handle("POST /api/addons/{id}/install", authed(s.handleAddonInstall))
	mux.Handle("POST /api/addons/{id}/remove", authed(s.handleAddonRemove))
	mux.Handle("POST /api/addons/{id}/update", authed(s.handleAddonUpdate))
	mux.Handle("GET /api/firc/status", authed(s.handleFircStatus))
	mux.Handle("GET /api/firc/groups", authed(s.handleFircGroups))
	mux.Handle("GET /api/firc/interfaces", authed(s.handleFircInterfaces))
	mux.Handle("POST /api/firc/groups", authed(s.handleFircGroupCreate))
	mux.Handle("PUT /api/firc/groups/{id}", authed(s.handleFircGroupUpdate))
	mux.Handle("DELETE /api/firc/groups/{id}", authed(s.handleFircGroupDelete))
	mux.Handle("POST /api/firc/groups/{id}/rules", authed(s.handleFircRuleCreate))
	mux.Handle("PUT /api/firc/groups/{id}/rules/{rule}", authed(s.handleFircRuleUpdate))
	mux.Handle("DELETE /api/firc/groups/{id}/rules/{rule}", authed(s.handleFircRuleDelete))
	mux.Handle("GET /api/firc/monitor", authed(s.handleFircMonitor))
	mux.Handle("GET /api/firc/dnsstats", authed(s.handleFircDNSStats))
	mux.Handle("POST /api/firc/check", authed(s.handleFircCheck))
	mux.Handle("GET /api/firc/catalog", authed(s.handleFircCatalog))
	mux.Handle("POST /api/firc/catalog/add", authed(s.handleFircCatalogAdd))
	mux.Handle("GET /api/firc/events", authed(s.handleFircEvents))
	mux.Handle("POST /api/firc/restart", authed(s.handleFircRestart))
	mux.Handle("GET /api/static-routes", authed(s.handleStaticRoutes))
	mux.Handle("GET /api/routing-table", authed(s.handleRoutingTable))
	mux.Handle("POST /api/static-routes", authed(s.handleStaticRouteCreate))
	mux.Handle("PUT /api/static-routes/{id}", authed(s.handleStaticRouteUpdate))
	mux.Handle("DELETE /api/static-routes/{id}", authed(s.handleStaticRouteDelete))
	mux.Handle("GET /api/dns", authed(s.handleDNSGet))
	mux.Handle("PUT /api/dns", authed(s.handleDNSPut))
	mux.Handle("POST /api/dns/test", authed(s.handleDNSTest))
	mux.Handle("GET /api/interfaces/{name}", authed(s.handleInterfaceGet))
	mux.Handle("PUT /api/interfaces/{name}", authed(s.handleInterfaceSave))
	mux.Handle("DELETE /api/interfaces/{name}/{family}", authed(s.handleInterfaceDelete))
	mux.Handle("POST /api/interfaces/{name}/apply", authed(s.handleInterfaceApply))
	mux.Handle("POST /api/jobs/{id}/confirm", authed(s.handleJobConfirm))
	mux.Handle("POST /api/jobs/{id}/revert", authed(s.handleJobRevert))
	mux.Handle("GET /api/firewall", authed(s.handleFirewall))
	mux.Handle("GET /api/ipv6", authed(s.handleIPv6Get))
	mux.Handle("PUT /api/ipv6", authed(s.handleIPv6Set))
	mux.Handle("GET /api/traffic", authed(s.handleTraffic))
	mux.Handle("GET /api/firewall/filter", authed(s.handleFilterGet))
	mux.Handle("PUT /api/firewall/filter", authed(s.handleFilterPut))
	mux.Handle("PUT /api/firewall/forwarding", authed(s.handleForwarding))
	mux.Handle("PUT /api/firewall/nat", authed(s.handleNAT))
	mux.Handle("GET /api/egress", authed(s.handleEgress))
	mux.Handle("POST /api/egress", authed(s.handleEgressCreate))
	mux.Handle("PUT /api/egress/{id}", authed(s.handleEgressUpdate))
	mux.Handle("DELETE /api/egress/{id}", authed(s.handleEgressDelete))
	mux.Handle("GET /api/portforwards", authed(s.handlePortForwards))
	mux.Handle("POST /api/portforwards", authed(s.handlePortForwardCreate))
	mux.Handle("PUT /api/portforwards/{id}", authed(s.handlePortForwardUpdate))
	mux.Handle("DELETE /api/portforwards/{id}", authed(s.handlePortForwardDelete))
	mux.Handle("GET /api/nft", authed(s.handleNFT))
	mux.Handle("POST /api/password", authed(s.handlePassword))
	mux.Handle("GET /api/audit", authed(s.handleAudit))

	var h http.Handler = mux
	h = s.recoverPanic(h)
	h = s.securityHeaders(h)
	h = s.logRequests(h)
	return h
}

// --- middleware ---

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("паника при обработке %s: %v\n%s", r.URL.Path, rec, debug.Stack())
				writeError(w, http.StatusInternalServerError, "внутренняя ошибка сервера")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s %s", auth.ClientIP(r), r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

// requireAuth пропускает только авторизованные запросы; для изменяющих
// методов дополнительно проверяется CSRF-токен.
func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.sessions.SessionFromRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "требуется вход в систему")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if err := auth.CheckCSRF(sess, r); err != nil {
				writeError(w, http.StatusForbidden, "неверный CSRF-токен, обновите страницу")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// redirectToHTTPS перенаправляет HTTP-трафик на HTTPS.
func (s *Server) redirectToHTTPS() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		_, httpsPort := hostPort(s.cfg.ListenHTTPS)
		if h, _, err := net.SplitHostPort(host); err == nil {
			if httpsPort == "" || httpsPort == "443" {
				host = h
			} else {
				host = net.JoinHostPort(h, httpsPort)
			}
		} else if httpsPort != "" && httpsPort != "443" {
			host = net.JoinHostPort(host, httpsPort)
		}
		target := "https://" + host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func hostPort(addr string) (string, string) {
	if strings.HasPrefix(addr, ":") {
		return "", strings.TrimPrefix(addr, ":")
	}
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	return addr, ""
}

// --- вспомогательные функции ответов ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// noCache запрещает долгое кеширование статики: после обновления пакета
// браузер должен сразу подхватывать новую версию интерфейса.
func noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("некорректный запрос: %w", err)
	}
	return nil
}

// --- обработчики страницы ---

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := StaticIndex()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "страница недоступна")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// currentState возвращает текущее состояние файрвола (копию под блокировкой).
func (s *Server) currentState() firewall.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.state
}

func (s *Server) applyState(st firewall.State) error {
	if _, err := s.fw.Apply(&st); err != nil {
		return err
	}
	if err := firewall.SaveState(s.cfg.StateFile, &st); err != nil {
		return err
	}
	s.mu.Lock()
	*s.state = st
	s.mu.Unlock()
	return nil
}

// syncForwarding применяет состояние IP-форвардинга к системе.
func (s *Server) syncForwarding(enabled bool) error {
	return sysctlx.SetForwarding(enabled, s.cfg.SysctlFile)
}
