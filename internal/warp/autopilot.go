package warp

// Автопилот WARP (порт логики watchdog из awg-manager): следит за
// выбранными туннелями WARP, проверяет связь и локацию через туннель
// (HTTP trace Cloudflare), при деградации ищет новый узел сканером и
// подменяет endpoint с активной обфускацией учётной записи.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"netmgr/internal/vpn"
)

// AutopilotPath — файл настроек и истории автопилота (без секретов).
var AutopilotPath = "/var/lib/netmgr/warp_autopilot.json"

// Тайминги сторожа (переменные — для тестов).
var (
	apStartDelay  = 10 * time.Second
	apVerifyDelay = 5 * time.Second
	apSwapTimeout = 120 * time.Second
	apSwapHits    = 5
	apBackoff     = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute}
)

// Состояния сторожа профиля.
const (
	APIdle          = "idle"
	APOK            = "ok"
	APDegraded      = "degraded"
	APSwapping      = "swapping"
	APBackoff       = "backoff"
	APNoAccount     = "no_account"
	APTargetMissing = "target_missing"
	APTargetStopped = "target_stopped"
	APError         = "error"
)

// APFilters — фильтры профиля автопилота (как WarpFilters в awg-manager).
type APFilters struct {
	Protocol         string   `json:"protocol"`
	ExcludeColos     []string `json:"exclude_colos"`
	AllowedCountries []string `json:"allowed_countries"`
	MaxRttMs         int      `json:"max_rtt_ms"`
	RequireTelegram  bool     `json:"require_telegram"`
}

// APProfile — профиль автопилота: один туннель WARP и правила контроля.
type APProfile struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Enabled          bool      `json:"enabled"`
	TargetKind       string    `json:"target_kind"` // awg | wireguard
	TargetID         string    `json:"target_id"`
	CheckIntervalSec int       `json:"check_interval_sec"`
	FailThreshold    int       `json:"fail_threshold"`
	CooldownSec      int       `json:"cooldown_sec"`
	Filters          APFilters `json:"filters"`
}

// APConfig — сохраняемая конфигурация автопилота.
type APConfig struct {
	ProfileMode     string      `json:"profile_mode"` // single | multi
	ActiveProfileID string      `json:"active_profile_id,omitempty"`
	AutoRename      *bool       `json:"auto_rename,omitempty"`
	Profiles        []APProfile `json:"profiles"`
}

// AutoRenameEnabled — переименовывать туннель по коду дата-центра
// (по умолчанию включено).
func (c APConfig) AutoRenameEnabled() bool {
	return c.AutoRename == nil || *c.AutoRename
}

// APTrace — результат проверки внутри туннеля.
type APTrace struct {
	LatencyMs int    `json:"latency_ms"`
	Colo      string `json:"colo,omitempty"`
	Loc       string `json:"loc,omitempty"`
	Warp      string `json:"warp,omitempty"`
}

// APWatch — текущее состояние сторожа профиля.
type APWatch struct {
	ProfileID     string       `json:"profile_id"`
	State         string       `json:"state"`
	Message       string       `json:"message,omitempty"`
	Fails         int          `json:"fails"`
	LastCheck     *time.Time   `json:"last_check,omitempty"`
	NextSwapAfter *time.Time   `json:"next_swap_after,omitempty"`
	Endpoint      string       `json:"endpoint,omitempty"`
	Trace         *APTrace     `json:"trace,omitempty"`
	LastSwap      *APSwapEvent `json:"last_swap,omitempty"`
}

// APCheckSample — один замер проверки для ленты статистики.
type APCheckSample struct {
	At        time.Time `json:"at"`
	OK        bool      `json:"ok"`
	LatencyMs int       `json:"latency_ms,omitempty"`
	Colo      string    `json:"colo,omitempty"`
	Loc       string    `json:"loc,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Swapped   bool      `json:"swapped,omitempty"`
}

// APStats — статистика проверок и подмен профиля (в памяти).
type APStats struct {
	ProfileID       string          `json:"profile_id"`
	StartedAt       time.Time       `json:"started_at"`
	EndpointSince   time.Time       `json:"endpoint_since,omitempty"`
	CurrentEndpoint string          `json:"current_endpoint,omitempty"`
	ChecksTotal     int             `json:"checks_total"`
	ChecksOK        int             `json:"checks_ok"`
	ChecksFail      int             `json:"checks_fail"`
	SwapsOK         int             `json:"swaps_ok"`
	SwapsFail       int             `json:"swaps_fail"`
	AvgLatencyMs    int             `json:"avg_latency_ms"`
	MinLatencyMs    int             `json:"min_latency_ms"`
	MaxLatencyMs    int             `json:"max_latency_ms"`
	Samples         []APCheckSample `json:"samples"`
	Colos           map[string]int  `json:"colos,omitempty"`
	latencySum      int64
	latencyCount    int
}

// APSwapEvent — запись журнала автоподмен.
type APSwapEvent struct {
	At          time.Time `json:"at"`
	ProfileID   string    `json:"profile_id"`
	ProfileName string    `json:"profile_name,omitempty"`
	TargetKind  string    `json:"target_kind,omitempty"`
	TargetID    string    `json:"target_id,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	OldEndpoint string    `json:"old_endpoint,omitempty"`
	NewEndpoint string    `json:"new_endpoint,omitempty"`
	Colo        string    `json:"colo,omitempty"`
	Loc         string    `json:"loc,omitempty"`
	PingMs      int       `json:"ping_ms,omitempty"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
}

// APState — полный снимок состояния автопилота для API.
type APState struct {
	Config  APConfig      `json:"config"`
	Watch   []APWatch     `json:"watch"`
	Stats   []APStats     `json:"stats"`
	History []APSwapEvent `json:"history"`
}

type apDisk struct {
	Config  APConfig      `json:"config"`
	History []APSwapEvent `json:"history"`
}

type apWatcher struct {
	cancel context.CancelFunc
	p      APProfile
}

type apWatchRun struct {
	fails     int
	nextSwap  time.Time
	backoffIx int
}

// Autopilot — менеджер сторожей автопилота WARP.
type Autopilot struct {
	mu      sync.Mutex
	loaded  bool
	started bool
	rootCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	swapMu  sync.Mutex

	cfg      APConfig
	history  []APSwapEvent
	watchers map[string]*apWatcher
	watch    map[string]*APWatch
	stats    map[string]*APStats
}

// NewAutopilot создаёт менеджер автопилота (конфиг читается лениво).
func NewAutopilot() *Autopilot {
	return &Autopilot{
		watchers: map[string]*apWatcher{},
		watch:    map[string]*APWatch{},
		stats:    map[string]*APStats{},
	}
}

func apBoolPtr(v bool) *bool { return &v }

// normalizeAPConfig приводит конфигурацию к допустимым значениям.
func normalizeAPConfig(cfg APConfig) APConfig {
	if cfg.ProfileMode != "multi" {
		cfg.ProfileMode = "single"
	}
	if cfg.AutoRename == nil {
		cfg.AutoRename = apBoolPtr(true)
	}
	if cfg.Profiles == nil {
		cfg.Profiles = []APProfile{}
	}
	seen := map[string]bool{}
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" || seen[p.ID] {
			p.ID = newAPProfileID()
		}
		seen[p.ID] = true
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			p.Name = fmt.Sprintf("Профиль %d", i+1)
		}
		if p.TargetKind != vpn.KindAWG && p.TargetKind != vpn.KindWireGuard {
			p.TargetKind = vpn.KindAWG
		}
		p.TargetID = strings.TrimSpace(p.TargetID)
		if p.CheckIntervalSec <= 0 {
			p.CheckIntervalSec = 60
		}
		p.CheckIntervalSec = clampInt(p.CheckIntervalSec, 15, 86400)
		if p.FailThreshold <= 0 {
			p.FailThreshold = 2
		}
		p.FailThreshold = clampInt(p.FailThreshold, 1, 100)
		if p.CooldownSec <= 0 {
			p.CooldownSec = 120
		}
		p.CooldownSec = clampInt(p.CooldownSec, 1, 86400)
		if p.Filters.Protocol != "wg" {
			p.Filters.Protocol = "awg"
		}
		p.Filters.ExcludeColos = normCodes(p.Filters.ExcludeColos)
		p.Filters.AllowedCountries = normCodes(p.Filters.AllowedCountries)
		p.Filters.MaxRttMs = clampInt(p.Filters.MaxRttMs, 0, 10000)
	}
	if cfg.ProfileMode == "single" {
		active := ""
		for _, p := range cfg.Profiles {
			if p.ID == cfg.ActiveProfileID && p.Enabled {
				active = p.ID
				break
			}
		}
		if active == "" {
			for _, p := range cfg.Profiles {
				if p.Enabled {
					active = p.ID
					break
				}
			}
		}
		cfg.ActiveProfileID = active
		for i := range cfg.Profiles {
			cfg.Profiles[i].Enabled = cfg.Profiles[i].ID == active
		}
	} else {
		found := false
		for _, p := range cfg.Profiles {
			if p.ID == cfg.ActiveProfileID {
				found = true
				break
			}
		}
		if !found {
			cfg.ActiveProfileID = ""
		}
	}
	return cfg
}

func newAPProfileID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "p-" + hex.EncodeToString(b[:])
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func normCodes(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.ToUpper(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (ap *Autopilot) loadLocked() {
	ap.loaded = true
	raw, err := os.ReadFile(AutopilotPath)
	if err != nil {
		ap.cfg = normalizeAPConfig(APConfig{})
		ap.history = []APSwapEvent{}
		return
	}
	var d apDisk
	if json.Unmarshal(raw, &d) != nil {
		ap.cfg = normalizeAPConfig(APConfig{})
		ap.history = []APSwapEvent{}
		return
	}
	ap.cfg = normalizeAPConfig(d.Config)
	ap.history = d.History
	if ap.history == nil {
		ap.history = []APSwapEvent{}
	}
}

func (ap *Autopilot) ensureLoadedLocked() {
	if !ap.loaded {
		ap.loadLocked()
	}
}

func (ap *Autopilot) saveDiskLocked() error {
	if dir := filepath.Dir(AutopilotPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(apDisk{Config: ap.cfg, History: ap.history}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(AutopilotPath, raw, 0600)
}

// Start загружает настройки и запускает сторожей профилей.
func (ap *Autopilot) Start(ctx context.Context) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.started {
		return
	}
	ap.ensureLoadedLocked()
	ap.rootCtx, ap.cancel = context.WithCancel(ctx)
	ap.started = true
	ap.reconcileLocked()
}

// Stop останавливает всех сторожей.
func (ap *Autopilot) Stop() {
	ap.mu.Lock()
	if ap.cancel != nil {
		ap.cancel()
		ap.cancel = nil
	}
	ap.started = false
	ap.mu.Unlock()
	ap.wg.Wait()
}

// Config возвращает копию сохранённой конфигурации.
func (ap *Autopilot) Config() APConfig {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	ap.ensureLoadedLocked()
	return cloneAPConfig(ap.cfg)
}

func cloneAPConfig(c APConfig) APConfig {
	raw, _ := json.Marshal(c)
	var out APConfig
	_ = json.Unmarshal(raw, &out)
	if out.Profiles == nil {
		out.Profiles = []APProfile{}
	}
	return out
}

// SaveConfig нормализует, сохраняет конфигурацию и пересоздаёт сторожей.
func (ap *Autopilot) SaveConfig(cfg APConfig) (APConfig, error) {
	cfg = normalizeAPConfig(cfg)
	ap.mu.Lock()
	defer ap.mu.Unlock()
	ap.ensureLoadedLocked()
	ap.cfg = cloneAPConfig(cfg)
	if err := ap.saveDiskLocked(); err != nil {
		return APConfig{}, err
	}
	if ap.started {
		ap.reconcileLocked()
	}
	return cloneAPConfig(ap.cfg), nil
}

// ResetStats сбрасывает статистику профиля (пустой id — всех профилей).
func (ap *Autopilot) ResetStats(profileID string) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if profileID == "" {
		ap.stats = map[string]*APStats{}
		return
	}
	delete(ap.stats, profileID)
}

// ClearHistory очищает журнал автоподмен.
func (ap *Autopilot) ClearHistory() error {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	ap.ensureLoadedLocked()
	ap.history = []APSwapEvent{}
	return ap.saveDiskLocked()
}

// State возвращает снимок конфигурации, сторожей, статистики и истории.
func (ap *Autopilot) State() APState {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	ap.ensureLoadedLocked()
	out := APState{
		Config:  cloneAPConfig(ap.cfg),
		Watch:   make([]APWatch, 0, len(ap.watch)),
		Stats:   make([]APStats, 0, len(ap.stats)),
		History: append([]APSwapEvent{}, ap.history...),
	}
	for id, p := range ap.cfg.Profiles {
		_ = id
		w := ap.watch[p.ID]
		if w == nil {
			out.Watch = append(out.Watch, APWatch{ProfileID: p.ID, State: APIdle})
		} else {
			out.Watch = append(out.Watch, cloneAPWatch(w))
		}
	}
	for _, ps := range ap.stats {
		out.Stats = append(out.Stats, cloneAPStats(ps))
	}
	sort.Slice(out.Stats, func(i, j int) bool { return out.Stats[i].ProfileID < out.Stats[j].ProfileID })
	return out
}

func cloneAPWatch(w *APWatch) APWatch {
	out := *w
	if w.LastCheck != nil {
		t := *w.LastCheck
		out.LastCheck = &t
	}
	if w.NextSwapAfter != nil {
		t := *w.NextSwapAfter
		out.NextSwapAfter = &t
	}
	if w.Trace != nil {
		t := *w.Trace
		out.Trace = &t
	}
	if w.LastSwap != nil {
		t := *w.LastSwap
		out.LastSwap = &t
	}
	return out
}

func cloneAPStats(ps *APStats) APStats {
	out := *ps
	out.Samples = append([]APCheckSample{}, ps.Samples...)
	if ps.Colos != nil {
		out.Colos = map[string]int{}
		for k, v := range ps.Colos {
			out.Colos[k] = v
		}
	}
	return out
}

// reconcileLocked пересоздаёт сторожей под текущую конфигурацию.
func (ap *Autopilot) reconcileLocked() {
	active := map[string]APProfile{}
	for _, p := range ap.cfg.Profiles {
		if p.Enabled && (ap.cfg.ProfileMode == "multi" || p.ID == ap.cfg.ActiveProfileID) {
			active[p.ID] = p
		}
	}
	for id, w := range ap.watchers {
		p, ok := active[id]
		if ok && reflect.DeepEqual(w.p, p) {
			continue
		}
		w.cancel()
		delete(ap.watchers, id)
	}
	known := map[string]bool{}
	for _, p := range ap.cfg.Profiles {
		known[p.ID] = true
	}
	for id := range ap.watch {
		if !known[id] {
			delete(ap.watch, id)
		}
	}
	for id := range ap.stats {
		if !known[id] {
			delete(ap.stats, id)
		}
	}
	// Сторожей, снятых с профилей, помечаем idle.
	for id, p := range ap.cfg.Profiles {
		_ = id
		if _, ok := active[p.ID]; !ok {
			if ws, ok := ap.watch[p.ID]; ok {
				ws.State = APIdle
				ws.Message = ""
				ws.Fails = 0
				ws.LastCheck = nil
				ws.NextSwapAfter = nil
			}
			continue
		}
		if _, running := ap.watchers[p.ID]; running {
			continue
		}
		if ap.rootCtx == nil {
			continue
		}
		ctx, cancel := context.WithCancel(ap.rootCtx)
		ap.watchers[p.ID] = &apWatcher{cancel: cancel, p: p}
		if _, ok := ap.watch[p.ID]; !ok {
			ap.watch[p.ID] = &APWatch{ProfileID: p.ID, State: APIdle}
		}
		if _, ok := ap.stats[p.ID]; !ok {
			ap.stats[p.ID] = &APStats{ProfileID: p.ID, StartedAt: time.Now()}
		}
		ap.wg.Add(1)
		go func(p APProfile) {
			defer ap.wg.Done()
			ap.runWatcher(ctx, p)
		}(p)
	}
}

func (ap *Autopilot) runWatcher(ctx context.Context, p APProfile) {
	st := &apWatchRun{}
	timer := time.NewTimer(apStartDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		ap.checkOnce(ctx, p, st)
		timer.Reset(time.Duration(p.CheckIntervalSec) * time.Second)
	}
}

// setWatch обновляет состояние профиля, если контекст ещё жив.
func (ap *Autopilot) setWatch(ctx context.Context, id string, mut func(ws *APWatch)) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	ws, ok := ap.watch[id]
	if !ok {
		ws = &APWatch{ProfileID: id, State: APIdle}
		ap.watch[id] = ws
	}
	mut(ws)
}

func (ap *Autopilot) recordSample(ctx context.Context, id string, now time.Time, ep string, tr *APTrace, ok bool, reason string) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	ps, okp := ap.stats[id]
	if !okp {
		ps = &APStats{ProfileID: id, StartedAt: now}
		ap.stats[id] = ps
	}
	if ps.StartedAt.IsZero() {
		ps.StartedAt = now
	}
	if ep != "" && ps.CurrentEndpoint != ep {
		ps.CurrentEndpoint = ep
		ps.EndpointSince = now
	} else if ep != "" && ps.EndpointSince.IsZero() {
		ps.EndpointSince = now
	}
	ps.ChecksTotal++
	smp := APCheckSample{At: now, OK: ok}
	if !ok && reason != "" {
		smp.Reason = reason
	}
	if tr != nil {
		smp.LatencyMs, smp.Colo, smp.Loc = tr.LatencyMs, tr.Colo, tr.Loc
	}
	if ok {
		ps.ChecksOK++
		if tr != nil && tr.LatencyMs > 0 {
			ps.latencySum += int64(tr.LatencyMs)
			ps.latencyCount++
			ps.AvgLatencyMs = int((ps.latencySum + int64(ps.latencyCount)/2) / int64(ps.latencyCount))
			if ps.MinLatencyMs == 0 || tr.LatencyMs < ps.MinLatencyMs {
				ps.MinLatencyMs = tr.LatencyMs
			}
			if tr.LatencyMs > ps.MaxLatencyMs {
				ps.MaxLatencyMs = tr.LatencyMs
			}
		}
		if tr != nil && tr.Colo != "" {
			if ps.Colos == nil {
				ps.Colos = map[string]int{}
			}
			ps.Colos[strings.ToUpper(tr.Colo)]++
		}
	} else {
		ps.ChecksFail++
	}
	ps.Samples = append(ps.Samples, smp)
	if len(ps.Samples) > 60 {
		ps.Samples = ps.Samples[len(ps.Samples)-60:]
	}
}

func (ap *Autopilot) recordSwapResult(ctx context.Context, id string, now time.Time, ok, swapped bool, newEp string, tr *APTrace) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	ps, exists := ap.stats[id]
	if !exists {
		ps = &APStats{ProfileID: id, StartedAt: now}
		ap.stats[id] = ps
	}
	if ok {
		ps.SwapsOK++
	} else {
		ps.SwapsFail++
	}
	if swapped && newEp != "" {
		ps.CurrentEndpoint = newEp
		ps.EndpointSince = now
	}
	if n := len(ps.Samples); n > 0 {
		ps.Samples[n-1].Swapped = true
	} else {
		sm := APCheckSample{At: now, OK: ok, Swapped: true}
		if tr != nil {
			sm.LatencyMs, sm.Colo, sm.Loc = tr.LatencyMs, tr.Colo, tr.Loc
		}
		ps.Samples = append(ps.Samples, sm)
	}
}

// evaluateAP проверяет результат trace по фильтрам профиля.
func evaluateAP(tr APTrace, err error, f APFilters, tg bool, tgOK bool) (reason string, coloBad bool) {
	return evaluateAPMode(tr, err, f, tg, tgOK, false)
}

// evaluateAPMode — как evaluateAP; для ProtonVPN не применяются правила
// Cloudflare (исключённые colo, warp=on и Telegram), как в awg-manager.
func evaluateAPMode(tr APTrace, err error, f APFilters, tg bool, tgOK bool, proton bool) (reason string, coloBad bool) {
	if err != nil {
		return "нет связи через туннель: " + err.Error(), false
	}
	if !proton {
		for _, c := range f.ExcludeColos {
			if strings.EqualFold(c, tr.Colo) {
				return "узел переехал в запрещённый колокейшн " + tr.Colo, true
			}
		}
	}
	if len(f.AllowedCountries) > 0 {
		ok := false
		for _, c := range f.AllowedCountries {
			if strings.EqualFold(c, tr.Loc) {
				ok = true
				break
			}
		}
		if !ok {
			return "страна выхода " + tr.Loc + " не из разрешённых", true
		}
	}
	if !proton && tr.Warp != "" && tr.Warp != "on" && tr.Warp != "plus" {
		return "трафик идёт мимо WARP (warp=" + tr.Warp + ")", false
	}
	if f.MaxRttMs > 0 && tr.LatencyMs > f.MaxRttMs {
		return fmt.Sprintf("задержка %d мс выше лимита %d мс", tr.LatencyMs, f.MaxRttMs), false
	}
	if !proton && f.RequireTelegram && tg && !tgOK {
		return "Telegram недоступен через туннель", false
	}
	return "", false
}

func bindIfaceControl(ifname string) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var opErr error
		if err := c.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET,
				syscall.SO_BINDTODEVICE, ifname)
		}); err != nil {
			return err
		}
		return opErr
	}
}

// traceViaTunnel выполняет HTTP-запрос /cdn-cgi/trace через интерфейс
// туннеля (SO_BINDTODEVICE) и возвращает задержку и локацию.
func traceViaTunnel(ctx context.Context, iface string) (APTrace, error) {
	var out APTrace
	if _, err := net.InterfaceByName(iface); err != nil {
		return out, errors.New("tunnel_not_running")
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	ips := []string{}
	seen := map[string]bool{}
	if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, innerTraceHost); err == nil {
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil && !seen[v4.String()] {
				seen[v4.String()] = true
				ips = append(ips, v4.String())
			}
		}
	}
	if !seen[innerTraceIP] {
		ips = append(ips, innerTraceIP)
	}
	body := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: " + innerTraceHost +
		"\r\nUser-Agent: netmgr\r\nConnection: close\r\n\r\n"
	var lastErr error
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		d := &net.Dialer{Timeout: 3 * time.Second, Control: bindIfaceControl(iface)}
		start := time.Now()
		conn, err := d.DialContext(actx, "tcp", net.JoinHostPort(ip, "80"))
		if err != nil {
			lastErr = err
			acancel()
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, werr := conn.Write([]byte(body))
		var raw []byte
		if werr == nil {
			raw, werr = io.ReadAll(io.LimitReader(conn, 8192))
		}
		_ = conn.Close()
		latency := int(time.Since(start).Milliseconds())
		if latency <= 0 {
			latency = 1
		}
		acancel()
		if werr != nil && len(raw) == 0 {
			lastErr = werr
			continue
		}
		text := string(raw)
		if !strings.HasPrefix(text, "HTTP/1.") {
			lastErr = errors.New("unexpected_response")
			continue
		}
		sep := strings.Index(text, "\r\n\r\n")
		respBody := ""
		if sep >= 0 {
			respBody = text[sep+4:]
		}
		colo, loc, warp := parseTrace([]byte("HTTP/1.1 200 OK\r\n\r\n" + respBody))
		out = APTrace{LatencyMs: latency, Colo: colo, Loc: loc, Warp: warp}
		return out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("connection_failed")
	}
	return out, lastErr
}

// telegramViaTunnel проверяет TCP-доступность Telegram через туннель.
func telegramViaTunnel(ctx context.Context, iface string) bool {
	actx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 3 * time.Second, Control: bindIfaceControl(iface)}
	conn, err := d.DialContext(actx, "tcp", net.JoinHostPort(innerTGIP, "443"))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// checkOnce — одна проверка профиля и, при необходимости, автоподмена.
func (ap *Autopilot) checkOnce(ctx context.Context, p APProfile, st *apWatchRun) {
	now := time.Now()
	t, err := vpn.Read(p.TargetKind, p.TargetID)
	if err != nil {
		ap.setWatch(ctx, p.ID, func(ws *APWatch) {
			ws.State, ws.Message, ws.LastCheck = APTargetMissing, "туннель не найден", &now
		})
		return
	}
	pa, _ := LoadProton()
	isProton := pa != nil && pa.Secrets.PrivateKey != "" && t.PrivateKey == pa.Secrets.PrivateKey
	if !isProton && strings.HasPrefix(strings.ToLower(t.ID), "proton") {
		isProton = true
	}
	var acct *Account
	if isProton {
		if pa == nil {
			ap.setWatch(ctx, p.ID, func(ws *APWatch) {
				ws.State, ws.Message, ws.LastCheck, ws.Fails = APNoAccount, "подключите ProtonVPN", &now, 0
			})
			return
		}
	} else {
		acct, _ = Load()
		if acct == nil {
			ap.setWatch(ctx, p.ID, func(ws *APWatch) {
				ws.State, ws.Message, ws.LastCheck, ws.Fails = APNoAccount, "зарегистрируйте учётную запись WARP", &now, 0
			})
			return
		}
	}
	if !vpn.Status(p.TargetKind, p.TargetID).Up {
		st.fails = 0
		ep := firstEndpoint(t)
		ap.setWatch(ctx, p.ID, func(ws *APWatch) {
			ws.State, ws.Message, ws.LastCheck, ws.Fails, ws.Endpoint =
				APTargetStopped, "туннель выключен — автопилот ждёт", &now, 0, ep
		})
		return
	}
	if isProton && pa.Source == ProtonSourceFree {
		if merr := ProtonMaintain(ctx, pa.ViaIface); merr != nil && ctx.Err() == nil {
			log.Printf("автопилот %s: продление ProtonVPN: %v", p.Name, merr)
		}
	}
	tr, terr := traceViaTunnel(ctx, p.TargetID)
	if ctx.Err() != nil {
		return
	}
	reason, coloBad := evaluateAPMode(tr, terr, p.Filters, p.Filters.RequireTelegram, true, isProton)
	if reason == "" && !isProton && p.Filters.RequireTelegram {
		tg := telegramViaTunnel(ctx, p.TargetID)
		reason, _ = evaluateAP(tr, nil, p.Filters, true, tg)
	}
	if coloBad && !isProton {
		time.Sleep(1500 * time.Millisecond)
		if ctx.Err() != nil {
			return
		}
		tr2, terr2 := traceViaTunnel(ctx, p.TargetID)
		if r2, bad2 := evaluateAP(tr2, terr2, p.Filters, p.Filters.RequireTelegram, true); r2 == "" || !bad2 {
			reason, coloBad, tr, terr = r2, false, tr2, terr2
		}
	}
	var trp *APTrace
	if terr == nil {
		tt := tr
		trp = &tt
	}
	ep := firstEndpoint(t)
	if reason == "" {
		st.fails, st.backoffIx = 0, 0
		ap.recordSample(ctx, p.ID, now, ep, trp, true, "")
		ap.setWatch(ctx, p.ID, func(ws *APWatch) {
			ws.State, ws.Message, ws.LastCheck, ws.Fails, ws.Endpoint, ws.Trace = APOK, "", &now, 0, ep, trp
			if !st.nextSwap.IsZero() {
				t := st.nextSwap
				ws.NextSwapAfter = &t
			}
		})
		return
	}
	st.fails++
	ap.recordSample(ctx, p.ID, now, ep, trp, false, reason)
	trigger := coloBad || st.fails >= p.FailThreshold
	ap.setWatch(ctx, p.ID, func(ws *APWatch) {
		ws.State, ws.Message, ws.LastCheck, ws.Fails, ws.Endpoint = APDegraded, reason, &now, st.fails, ep
		if trp != nil {
			ws.Trace = trp
		}
	})
	if !trigger || (!st.nextSwap.IsZero() && now.Before(st.nextSwap)) {
		return
	}
	if isProton {
		ap.swapProton(ctx, p, pa, ep, reason, st)
		return
	}
	ap.swap(ctx, p, acct, t, ep, reason, st)
}

// swapProton — смена сервера туннеля ProtonVPN: следующий подходящий
// сервер из списка (страны — из фильтра профиля, быстрые выше) с проверкой
// трафика после каждой попытки.
func (ap *Autopilot) swapProton(ctx context.Context, p APProfile, pa *ProtonAccount, oldEp, reason string, st *apWatchRun) {
	if !ap.swapMu.TryLock() {
		ap.setWatch(ctx, p.ID, func(ws *APWatch) {
			ws.State, ws.Message = APBackoff, "сканер занят — повтор на следующей проверке"
		})
		return
	}
	defer ap.swapMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	name := p.Name
	ap.mu.Lock()
	for _, cp := range ap.cfg.Profiles {
		if cp.ID == p.ID && cp.Name != "" {
			name = cp.Name
		}
	}
	ap.mu.Unlock()
	now := time.Now()
	ap.setWatch(ctx, p.ID, func(ws *APWatch) {
		ws.State, ws.Message = APSwapping, "смена сервера ProtonVPN: "+reason
	})
	ev := APSwapEvent{
		At: now, ProfileID: p.ID, ProfileName: name, TargetKind: p.TargetKind, TargetID: p.TargetID,
		Reason: reason, OldEndpoint: oldEp,
	}
	cands := make([]ProtonServer, 0, len(pa.Servers))
	for _, srv := range pa.Servers {
		if srv.Endpoint == oldEp {
			continue
		}
		if len(p.Filters.AllowedCountries) > 0 {
			ok := false
			for _, c := range p.Filters.AllowedCountries {
				if strings.EqualFold(c, srv.Country) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		cands = append(cands, srv)
	}
	if len(cands) == 0 {
		ap.finishSwap(ctx, p, ev, st, errors.New("в списке ProtonVPN нет другого подходящего сервера"), nil, true, false)
		return
	}
	tries := len(cands)
	if tries > 3 {
		tries = 3
	}
	var lastErr error
	swapped := false
	for _, srv := range cands[:tries] {
		if ctx.Err() != nil {
			return
		}
		ev.NewEndpoint, ev.Loc, ev.PingMs = srv.Endpoint, srv.Country, srv.PingMs
		cur, err := vpn.Read(p.TargetKind, p.TargetID)
		if err != nil {
			lastErr = err
			continue
		}
		if len(cur.Peers) == 0 {
			cur.Peers = []vpn.Peer{{}}
		}
		prevEp := cur.Peers[0].Endpoint
		cur.Peers[0].Endpoint = srv.Endpoint
		cur.Peers[0].PublicKey = srv.PublicKey
		if err := cur.Save(p.TargetKind); err != nil {
			lastErr = err
			continue
		}
		if pa.ViaIface != "" {
			if err := ApplyProtonRoute(pa.ViaIface, srv.Endpoint); err != nil {
				lastErr = err
				continue
			}
			if prevEp != "" && prevEp != srv.Endpoint {
				ClearProtonRoute(pa.ViaIface, prevEp)
			}
		}
		if vpn.Status(p.TargetKind, p.TargetID).Up {
			if err := vpn.ApplyLive(p.TargetKind, p.TargetID); err != nil {
				_, _ = vpn.Down(p.TargetKind, p.TargetID)
				if _, uerr := vpn.Up(p.TargetKind, p.TargetID); uerr != nil {
					lastErr = uerr
					continue
				}
			}
		}
		swapped = true
		select {
		case <-ctx.Done():
			return
		case <-time.After(apVerifyDelay):
		}
		tr, terr := traceViaTunnel(ctx, p.TargetID)
		if terr != nil {
			lastErr = fmt.Errorf("%s: %w", srv.Name, terr)
			continue
		}
		if r, _ := evaluateAPMode(tr, nil, p.Filters, false, true, true); r != "" {
			lastErr = fmt.Errorf("%s: %s", srv.Name, r)
			continue
		}
		ap.finishSwap(ctx, p, ev, st, nil, &tr, false, true)
		return
	}
	ap.finishSwap(ctx, p, ev, st, lastErr, nil, false, swapped)
}

func firstEndpoint(t *vpn.Tunnel) string {
	if t != nil && len(t.Peers) > 0 {
		return t.Peers[0].Endpoint
	}
	return ""
}

// warpTunnelNameCode — имя «WARP <COLO>» как при создании туннеля WARP.
func warpTunnelNameCode(colo string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(colo)) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "WARP " + b.String()
}

func (ap *Autopilot) swap(ctx context.Context, p APProfile, acct *Account, t *vpn.Tunnel, oldEp, reason string, st *apWatchRun) {
	if !ap.swapMu.TryLock() {
		ap.setWatch(ctx, p.ID, func(ws *APWatch) {
			ws.State, ws.Message = APBackoff, "сканер занят — повтор на следующей проверке"
		})
		return
	}
	defer ap.swapMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	name := p.Name
	ap.mu.Lock()
	for _, cp := range ap.cfg.Profiles {
		if cp.ID == p.ID && cp.Name != "" {
			name = cp.Name
		}
	}
	autoRename := ap.cfg.AutoRenameEnabled()
	ap.mu.Unlock()

	now := time.Now()
	ap.setWatch(ctx, p.ID, func(ws *APWatch) {
		ws.State, ws.Message = APSwapping, "поиск нового узла: "+reason
	})
	ev := APSwapEvent{
		At: now, ProfileID: p.ID, ProfileName: name, TargetKind: p.TargetKind, TargetID: p.TargetID,
		Reason: reason, OldEndpoint: oldEp,
	}
	proto := p.Filters.Protocol
	if proto != "wg" {
		proto = "awg"
	}
	sp := ScanParams{
		Protocol: proto, MaxHits: apSwapHits,
		ExcludeColos:     append([]string{}, p.Filters.ExcludeColos...),
		AllowedCountries: append([]string{}, p.Filters.AllowedCountries...),
		MaxRttMs:         p.Filters.MaxRttMs, ProbeTG: p.Filters.RequireTelegram,
	}
	sc := NewScanner()
	if err := sc.Start(acct, sp); err != nil {
		ap.finishSwap(ctx, p, ev, st, fmt.Errorf("запуск сканера: %w", err), nil, false, false)
		return
	}
	deadline := time.NewTimer(apSwapTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
scanLoop:
	for {
		select {
		case <-ctx.Done():
			sc.Stop()
			return
		case <-deadline.C:
			sc.Stop()
			ap.finishSwap(ctx, p, ev, st, errors.New("сканер не нашёл новый узел за отведённое время"), nil, true, false)
			return
		case <-tick.C:
			if !sc.State().Running {
				break scanLoop
			}
		}
	}
	hits := sc.State().Hits
	var best *ScanHit
	for i := range hits {
		if NormalizeEndpoint(hits[i].Endpoint) != "" && hits[i].Endpoint != oldEp {
			best = &hits[i]
			break
		}
	}
	if best == nil {
		ap.finishSwap(ctx, p, ev, st, errors.New("ни одного подходящего узла не найдено"), nil, true, false)
		return
	}
	ev.NewEndpoint, ev.Colo, ev.Loc, ev.PingMs = best.Endpoint, best.Colo, best.Loc, int(best.PingMs)
	newEp, err := applyAutopilotSwap(p.TargetKind, p.TargetID, best.Endpoint, acct, autoRename, best.Colo)
	if err != nil {
		ap.finishSwap(ctx, p, ev, st, fmt.Errorf("подмена endpoint: %w", err), nil, false, false)
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(apVerifyDelay):
	}
	tr, terr := traceViaTunnel(ctx, p.TargetID)
	if terr != nil {
		ap.finishSwap(ctx, p, ev, st, fmt.Errorf("после подмены нет связи: %v", terr), nil, false, true)
		return
	}
	tgOK := true
	if p.Filters.RequireTelegram {
		tgOK = telegramViaTunnel(ctx, p.TargetID)
	}
	if r, _ := evaluateAP(tr, nil, p.Filters, p.Filters.RequireTelegram, tgOK); r != "" {
		ap.finishSwap(ctx, p, ev, st, errors.New("после подмены: "+r), &tr, false, true)
		return
	}
	ev.Colo, ev.Loc = tr.Colo, tr.Loc
	if tr.Colo != "" && autoRename {
		// Имя уже обновлено по коду из скана; при расхождении уточняем.
		if name2 := warpTunnelNameCode(tr.Colo); name2 != "" {
			if cur, rerr := vpn.Read(p.TargetKind, p.TargetID); rerr == nil && cur.Name != name2 {
				cur.Name = name2
				_ = cur.Save(p.TargetKind)
			}
			ev.ProfileName = name2
		}
	}
	_ = newEp
	ap.finishSwap(ctx, p, ev, st, nil, &tr, false, true)
}

// applyAutopilotSwap меняет endpoint (и активную обфускацию для AWG)
// туннеля, применяет конфиг на лету, если туннель поднят.
func applyAutopilotSwap(kind, id, endpoint string, acct *Account, autoRename bool, colo string) (string, error) {
	t, err := vpn.Read(kind, id)
	if err != nil {
		return "", err
	}
	if len(t.Peers) == 0 {
		return "", errors.New("в туннеле нет пиров")
	}
	t.Peers[0].Endpoint = endpoint
	if kind == vpn.KindAWG && acct != nil && acct.Obfs != nil {
		o := acct.Obfs
		t.Amnezia = &vpn.AmneziaParams{
			Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax,
			H1: 1, H2: 2, H3: 3, H4: 4,
			I1: o.I1, I2: o.I2, I3: o.I3, I4: o.I4, I5: o.I5,
		}
	}
	if autoRename && colo != "" {
		if nm := warpTunnelNameCode(colo); nm != "" {
			t.Name = nm
		}
	}
	if err := t.Save(kind); err != nil {
		return "", err
	}
	if vpn.Status(kind, id).Up {
		if err := vpn.ApplyLive(kind, id); err != nil {
			// Смена endpoint могла не примениться на лету — перезапускаем.
			_, _ = vpn.Down(kind, id)
			if _, uerr := vpn.Up(kind, id); uerr != nil {
				return "", uerr
			}
		}
	}
	return endpoint, nil
}

func (ap *Autopilot) finishSwap(ctx context.Context, p APProfile, ev APSwapEvent, st *apWatchRun, err error, tr *APTrace, noHits, swapped bool) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	ev.OK = err == nil
	if err != nil {
		ev.Error = err.Error()
	}
	state, msg := APOK, ""
	if err != nil {
		d := apBackoff[min(st.backoffIx, len(apBackoff)-1)]
		st.backoffIx++
		st.nextSwap = now.Add(d)
		msg = fmt.Sprintf("%s — повтор через %s", err.Error(), d)
	}
	switch {
	case noHits:
		state = APBackoff
	case !swapped:
		state = APDegraded
	case err != nil:
		st.fails = 0
		state = APDegraded
	default:
		st.fails, st.backoffIx = 0, 0
		st.nextSwap = now.Add(time.Duration(p.CooldownSec) * time.Second)
		state = APOK
		msg = ""
	}
	evCopy := ev
	ap.mu.Lock()
	if ctx.Err() == nil {
		ap.history = append(ap.history, ev)
		if len(ap.history) > 100 {
			ap.history = ap.history[len(ap.history)-100:]
		}
		_ = ap.saveDiskLocked()
		ws, ok := ap.watch[p.ID]
		if !ok {
			ws = &APWatch{ProfileID: p.ID}
			ap.watch[p.ID] = ws
		}
		ws.State, ws.Message, ws.LastCheck = state, msg, &now
		if !st.nextSwap.IsZero() {
			t := st.nextSwap
			ws.NextSwapAfter = &t
		}
		ws.LastSwap = &evCopy
		if swapped {
			ws.Endpoint, ws.Fails, ws.Trace = ev.NewEndpoint, st.fails, tr
		}
	}
	ap.mu.Unlock()
	ap.recordSwapResult(ctx, p.ID, now, ev.OK, swapped, ev.NewEndpoint, tr)
}
