package warp

// Сканер эндпоинтов WARP: перебирает адреса из пулов Cloudflare и
// проверяет их настоящим рукопожатием WireGuard — попадание значит,
// что эндпоинт отвечает на ключи учётной записи. Перенос логики
// c-core/warpscout (без C-движка) на чистый Go.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"netmgr/internal/signature"
)

// DefaultPrefixes — пулы адресов эндпоинтов WARP (из awg-manager).
var DefaultPrefixes = []string{
	"162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24",
	"188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
	"8.6.112.0/24", "8.34.70.0/24", "8.34.146.0/24", "8.35.211.0/24",
	"8.39.125.0/24", "8.39.204.0/24", "8.39.214.0/24", "8.47.69.0/24",
}

// DefaultPorts — порты, на которых WARP принимает WireGuard (из awg-manager).
var DefaultPorts = []int{
	2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928,
	934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
	1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233,
	5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
}

// ScanParams — параметры скана; нулевые значения заменяются умолчаниями
// (как в awg-manager: 1500 кандидатов, 10 попаданий, 48 потоков, 1.5 с).
type ScanParams struct {
	Prefixes      []string `json:"prefixes,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	MaxCandidates int      `json:"max_candidates,omitempty"`
	MaxHits       int      `json:"max_hits,omitempty"`
	Concurrency   int      `json:"concurrency,omitempty"`
	TimeoutMs     int      `json:"timeout_ms,omitempty"`
	PPS           int      `json:"pps,omitempty"`
	// Обфускация (логика awg-manager): протокол рукопожатия, профиль
	// сигнатуры I1–I5, домен и параметры junk-пакетов. Protocol "wg" —
	// обычный WireGuard без обфускации.
	Protocol string `json:"protocol,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Jc       int    `json:"jc,omitempty"`
	Jmin     int    `json:"jmin,omitempty"`
	Jmax     int    `json:"jmax,omitempty"`
	// Ifname — интерфейс выхода сканера (SO_BINDTODEVICE, как
	// ifname в c-core/warpscout); пусто — маршрут по умолчанию.
	Iface string `json:"ifname,omitempty"`
	// Отбор попаданий (evaluate в c-core): пинг, дата-центры, страны.
	MaxRttMs         int      `json:"max_rtt_ms,omitempty"`
	ExcludeColos     []string `json:"exclude_colos,omitempty"`
	AllowedCountries []string `json:"allowed_countries,omitempty"`
	ProbeTG          bool     `json:"probe_tg,omitempty"` // Telegram внутри туннеля
	Autopick         bool     `json:"autopick,omitempty"` // подбор обфускации перед сканом
	// Скан никогда не меняет активную обфускацию и туннели: параметры
	// применяются только явными действиями (диалог, «Применить»,
	// «Подменить»).
}

// withAccountDefaults — как в awg-manager: скан WARP по умолчанию идёт
// с активной обфускацией учётной записи (Jc/Jmin/Jmax, профиль, домен);
// явно переданные в запросе значения их перекрывают.
func (p ScanParams) withAccountDefaults(acct *Account) ScanParams {
	if p.Protocol != "wg" && acct != nil && acct.Obfs != nil {
		o := acct.Obfs
		if p.Profile == "" {
			p.Profile = o.Profile
		}
		if p.Domain == "" {
			p.Domain = o.Domain
		}
		if p.Jc <= 0 {
			p.Jc = o.Jc
		}
		if p.Jmin <= 0 {
			p.Jmin = o.Jmin
		}
		if p.Jmax <= 0 {
			p.Jmax = o.Jmax
		}
	}
	return p.withDefaults()
}

func (p ScanParams) withDefaults() ScanParams {
	if p.MaxCandidates <= 0 {
		p.MaxCandidates = 1500
	}
	if p.MaxHits <= 0 {
		p.MaxHits = 10
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 48
	}
	if p.Concurrency > 256 {
		p.Concurrency = 256
	}
	if p.TimeoutMs <= 0 {
		p.TimeoutMs = 1500
	}
	if p.PPS <= 0 {
		p.PPS = 200
	}
	if p.Protocol != "wg" {
		p.Protocol = "awg"
	}
	if p.Protocol == "awg" {
		// Умолчания awg-manager: профиль quic_initial, junk Jc 4,
		// размеры 40–70 байт.
		if p.Profile == "" {
			p.Profile = "quic_initial"
		}
		if p.Jc <= 0 {
			p.Jc = 4
		}
		if p.Jmin <= 0 {
			p.Jmin = 40
		}
		if p.Jmax <= 0 {
			p.Jmax = 70
		}
		if p.Jmax < p.Jmin {
			p.Jmax = p.Jmin
		}
	}
	return p
}

// ScanAWGInfo — активная обфускация скана (для чипа в интерфейсе).
type ScanAWGInfo struct {
	Protocol string `json:"protocol"`
	Profile  string `json:"profile,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Jc       int    `json:"jc,omitempty"`
	Jmin     int    `json:"jmin,omitempty"`
	Jmax     int    `json:"jmax,omitempty"`
	SigBytes int    `json:"sig_bytes,omitempty"` // суммарный размер I1–I5
}

// ScanHit — рабочий эндпоинт: отклик рукопожатия, пинг через туннель
// и локация из trace Cloudflare.
type ScanHit struct {
	Endpoint string `json:"endpoint"`
	RTTMs    int64  `json:"rtt_ms"` // рукопожатие
	PingMs   int64  `json:"ping_ms,omitempty"`
	Colo     string `json:"colo,omitempty"` // FRA, MOW…
	Loc      string `json:"loc,omitempty"`  // страна: RU, DE…
	TgOK     bool   `json:"tg_ok,omitempty"`
}

// ScanState — состояние скана для API.
type ScanState struct {
	Running   bool         `json:"running"`
	Done      int          `json:"done"`
	Total     int          `json:"total"`
	Hits      []ScanHit    `json:"hits"`
	StartedAt *time.Time   `json:"started_at,omitempty"`
	AWG       *ScanAWGInfo `json:"awg,omitempty"`
}

// endpoint — кандидат: адрес и порт. ip — массив, чтобы endpoint
// можно было использовать ключом карты (срез net.IP не сравнивается).
type endpoint struct {
	ip   [4]byte
	port int
}

func (e endpoint) String() string {
	return net.JoinHostPort(net.IP(e.ip[:]).String(), strconv.Itoa(e.port))
}

// buildCandidates строит список кандидатов: при небольшом пространстве —
// полный перебор с частичной перестановкой Фишера-Йетса, при большом —
// случайная выборка без повторов (как в c-core/warpscout).
func buildCandidates(prefixes []string, ports []int, max int) []endpoint {
	type pfx struct {
		base  uint32
		hosts uint64
	}
	var pfs []pfx
	var hostsTotal uint64
	for _, p := range prefixes {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(p))
		if err != nil || ipnet.IP.To4() == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones > 32 {
			continue
		}
		hosts := uint64(1) << uint(32-ones)
		pfs = append(pfs, pfx{base: binary.BigEndian.Uint32(ipnet.IP.To4()), hosts: hosts})
		hostsTotal += hosts
	}
	if len(pfs) == 0 || len(ports) == 0 || max <= 0 {
		return nil
	}
	total := hostsTotal * uint64(len(ports))

	ipAt := func(base uint32, h uint64) [4]byte {
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], base+uint32(h))
		return ip
	}

	if total <= 262144 {
		all := make([]endpoint, 0, total)
		for _, pf := range pfs {
			for h := uint64(0); h < pf.hosts; h++ {
				ip := ipAt(pf.base, h)
				for _, port := range ports {
					all = append(all, endpoint{ip: ip, port: port})
				}
			}
		}
		n := len(all)
		for i := 0; i < n && i < max; i++ {
			j := i + rand.Intn(n-i)
			all[i], all[j] = all[j], all[i]
		}
		if n > max {
			n = max
		}
		return all[:n]
	}

	// Огромное пространство: случайная выборка без повторов.
	seen := make(map[endpoint]struct{}, max)
	out := make([]endpoint, 0, max)
	attempts := max*8 + 64
	for len(out) < max && attempts > 0 {
		attempts--
		pf := pfs[rand.Intn(len(pfs))]
		h := rand.Uint64() % pf.hosts
		ep := endpoint{ip: ipAt(pf.base, h), port: ports[rand.Intn(len(ports))]}
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	return out
}

// probePre — пакеты перед рукопожатием, как send_handshake в
// c-core/warpscout: сигнатура I1–I5 (если задана) и junk-пакеты
// Jc штук размером Jmin..Jmax байт. Без них DPI отбрасывает трафик.
type probePre struct {
	sig  [][]byte
	jc   int
	jmin int
	jmax int
}

// send отправляет пакеты обфускации одним потоком перед initiation.
func (p probePre) send(conn net.Conn) error {
	for _, pkt := range p.sig {
		if len(pkt) == 0 {
			continue
		}
		if _, err := conn.Write(pkt); err != nil {
			return err
		}
	}
	for j := 0; j < p.jc; j++ {
		n := p.jmin
		if p.jmax > p.jmin {
			n += rand.Intn(p.jmax - p.jmin + 1)
		}
		if n <= 0 {
			continue
		}
		junk := make([]byte, n)
		rand.Read(junk)
		if _, err := conn.Write(junk); err != nil {
			return err
		}
	}
	return nil
}

// dialProbe — UDP-соединение с эндпоинтом; ifname привязывает сокет
// к интерфейсу выхода (SO_BINDTODEVICE — как в c-core/warpscout).
func dialProbe(ep endpoint, ifname string) (net.Conn, error) {
	d := &net.Dialer{}
	if ifname != "" {
		d.Control = func(network, address string, c syscall.RawConn) error {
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
	return d.Dial("udp4", ep.String())
}

// probeOpts — параметры одной пробы: обфускация, интерфейс, таймауты
// и проверки внутри туннеля.
type probeOpts struct {
	pre       probePre
	ifname    string
	timeout   time.Duration // рукопожатие и пинг
	src       [4]byte       // адрес туннеля
	traceIP   [4]byte
	traceHost string
	tg        bool // проверять Telegram внутри туннеля
}

// probeResult — результат пробы: отклик рукопожатия, пинг через
// туннель и локация из API Cloudflare (trace).
type probeResult struct {
	HandshakeMs int64
	PingMs      int64
	Colo        string
	Loc         string
	TgOK        bool
	TraceOK     bool
}

// probeOne — рукопожатие с одним эндпоинтом и проверки внутри туннеля
// (пинг обязателен — как evaluate в c-core).
func probeOne(ctx context.Context, ep endpoint, id *hsIdentity, opts probeOpts) (probeResult, error) {
	var res probeResult
	idx := randUint32()
	sess, msg, err := id.createInitiation(idx)
	if err != nil {
		return res, err
	}
	return probeOneMsg(ctx, ep, sess, msg, opts)
}

// probeOneMsg — проба уже собранной initiation (общая для probeOne).
func probeOneMsg(ctx context.Context, ep endpoint, sess *hsSession, msg []byte, opts probeOpts) (probeResult, error) {
	var res probeResult
	pre, ifname, timeout := opts.pre, opts.ifname, opts.timeout
	idx := sess.localIdx
	conn, err := dialProbe(ep, ifname)
	if err != nil {
		return res, err
	}
	defer conn.Close()
	// Остановка скана закрывает соединение и прерывает ожидание.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	deadline := time.Now().Add(timeout)
	sent := time.Now()
	sendAll := func() error {
		if err := pre.send(conn); err != nil {
			return err
		}
		_, err := conn.Write(msg)
		return err
	}
	if err := sendAll(); err != nil {
		return res, err
	}
	window := timeout / 2
	buf := make([]byte, 2048)
	for {
		if time.Now().After(deadline) {
			return res, errors.New("нет ответа рукопожатия")
		}
		if err := conn.SetReadDeadline(time.Now().Add(window)); err != nil {
			return res, err
		}
		n, err := conn.Read(buf)
		if err != nil {
			// Таймаут окна — повтор, затем ожидание до общего дедлайна.
			window = time.Until(deadline)
			sent = time.Now()
			if err := sendAll(); err != nil {
				return res, err
			}
			continue
		}
		if n != wgRespLen || buf[0] != wgMsgResp ||
			binary.LittleEndian.Uint32(buf[8:]) != idx {
			continue // чужой или неполный пакет
		}
		if err := sess.consumeResponse(buf[:n]); err == nil {
			res.HandshakeMs = time.Since(sent).Milliseconds()
			break
		}
	}
	// Проверки внутри туннеля: пинг обязателен, trace и Telegram —
	// по возможности (локация берётся из API Cloudflare).
	inner, err := innerProbes(ctx, sess, conn, opts.src, opts, buf)
	if err != nil {
		return res, err
	}
	res.PingMs = inner.PingMs
	res.Colo = inner.Colo
	res.Loc = inner.Loc
	res.TgOK = inner.TgOK
	res.TraceOK = inner.TraceOK
	return res, nil
}

// hitLatency — задержка строки: пинг через туннель, иначе рукопожатие.
func hitLatency(h ScanHit) int64 {
	if h.PingMs > 0 {
		return h.PingMs
	}
	return h.RTTMs
}

// passFilters — отбор попаданий (evaluate в c-core): пинг в пределах
// порога, исключённые дата-центры, разрешённые страны.
func passFilters(p ScanParams, r probeResult) bool {
	if p.MaxRttMs > 0 && r.PingMs > int64(p.MaxRttMs) {
		return false
	}
	if len(p.ExcludeColos) > 0 && codeIn(p.ExcludeColos, r.Colo) {
		return false
	}
	if len(p.AllowedCountries) > 0 && !codeIn(p.AllowedCountries, r.Loc) {
		return false
	}
	return true
}

// codeIn — код (FRA, RU…) есть в списке (без учёта регистра).
func codeIn(list []string, v string) bool {
	if v == "" {
		return false
	}
	for _, c := range list {
		if strings.EqualFold(strings.TrimSpace(c), v) {
			return true
		}
	}
	return false
}

// insertSortedHit вставляет попадание в список по задержке —
// быстрый эндпоинт всегда выше медленного.
func insertSortedHit(hits *[]ScanHit, h ScanHit) {
	i := sort.Search(len(*hits), func(i int) bool {
		return hitLatency((*hits)[i]) > hitLatency(h)
	})
	*hits = append(*hits, ScanHit{})
	copy((*hits)[i+1:], (*hits)[i:])
	(*hits)[i] = h
}

// Scanner — асинхронный сканер: состояние под мьютексом, остановка
// отменой контекста.
type Scanner struct {
	mu     sync.Mutex
	state  ScanState
	cancel context.CancelFunc

	// Подбор маскировки (find-junk) — отдельное состояние.
	fjMu     sync.Mutex
	fjState  FJState
	fjCancel context.CancelFunc

	// pending — скан, ожидающий окончания автоподбора обфускации.
	pendingMu sync.Mutex
	pending   *pendingScan
}

// pendingScan — отложенный скан: стартует после find-junk с лучшим
// набором параметров.
type pendingScan struct {
	acct   *Account
	params ScanParams
}

// NewScanner создаёт остановленный сканер.
func NewScanner() *Scanner {
	return &Scanner{state: ScanState{Hits: []ScanHit{}}}
}

// Start запускает скан; отказывает, если предыдущий ещё идёт.
func (sc *Scanner) Start(acct *Account, params ScanParams) error {
	if acct == nil || acct.PrivateKey == "" || acct.PeerPublicKey == "" {
		return errors.New("нет учётной записи WARP — зарегистрируйте её")
	}
	id, err := newHSIdentity(acct.PrivateKey, acct.PeerPublicKey, acct.ClientID)
	if err != nil {
		return err
	}
	p := params.withAccountDefaults(acct)

	// Автоподбор обфускации: сначала find-junk, затем автоматически
	// скан с лучшим набором (как тумблер в awg-manager).
	if p.Autopick && p.Protocol == "awg" {
		sc.pendingMu.Lock()
		if sc.pending != nil {
			sc.pendingMu.Unlock()
			return errors.New("подбор обфускации уже запущен")
		}
		sc.pending = &pendingScan{acct: acct, params: p}
		sc.pendingMu.Unlock()
		if err := sc.FindJunkStart(acct, FindJunkParams{
			Profile: "random", Attempts: fjDefaultAttempts,
			Threshold: fjDefaultThreshold, Iface: p.Iface,
		}); err != nil {
			sc.pendingMu.Lock()
			sc.pending = nil
			sc.pendingMu.Unlock()
			return err
		}
		return nil
	}

	// Пакеты обфускации — логика awg-manager: сигнатура I1–I5
	// генерируется из профиля, junk — Jc пакетов случайного размера.
	// Всё шлётся перед initiation в одном потоке.
	pre := probePre{jc: p.Jc, jmin: p.Jmin, jmax: p.Jmax}
	var awgInfo *ScanAWGInfo
	if p.Protocol == "awg" {
		awgInfo = &ScanAWGInfo{
			Protocol: p.Protocol, Jc: p.Jc, Jmin: p.Jmin, Jmax: p.Jmax,
		}
		prof := signature.CanonicalProtocol(p.Profile)
		if prof == "" && p.Profile != "" && !strings.EqualFold(p.Profile, "none") {
			return fmt.Errorf("неизвестный профиль сигнатуры: %s", p.Profile)
		}
		if prof != "" {
			res, err := signature.GenerateWithOptions(prof,
				signature.GenerateOptions{Domain: strings.TrimSpace(p.Domain)})
			if err != nil {
				return fmt.Errorf("генерация сигнатуры: %w", err)
			}
			for _, cps := range []string{res.Packets.I1, res.Packets.I2, res.Packets.I3, res.Packets.I4, res.Packets.I5} {
				raw, err := signature.CPSToRaw(cps)
				if err != nil {
					return fmt.Errorf("сигнатура: %w", err)
				}
				if len(raw) > 0 {
					pre.sig = append(pre.sig, raw)
					awgInfo.SigBytes += len(raw)
				}
			}
			awgInfo.Profile = prof
			awgInfo.Domain = res.Domain
		}
	}
	prefixes := p.Prefixes
	if len(prefixes) == 0 {
		prefixes = DefaultPrefixes
	}
	ports := p.Ports
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	if p.Iface != "" {
		if _, err := net.InterfaceByName(p.Iface); err != nil {
			return fmt.Errorf("интерфейс выхода %q не найден", p.Iface)
		}
	}
	cands := buildCandidates(prefixes, ports, p.MaxCandidates)
	if len(cands) == 0 {
		return errors.New("нет кандидатов: проверьте префиксы и порты")
	}
	timeout := time.Duration(p.TimeoutMs) * time.Millisecond
	opts := probeOpts{
		pre: pre, ifname: p.Iface, timeout: timeout,
		traceHost: innerTraceHost, traceIP: resolveTraceIP(),
		tg: p.ProbeTG,
	}
	opts.src, _ = addr4(strings.SplitN(acct.AddressV4, "/", 2)[0])

	sc.mu.Lock()
	if sc.state.Running {
		sc.mu.Unlock()
		return errors.New("скан уже идёт")
	}
	now := time.Now()
	sc.state = ScanState{
		Running: true, Total: len(cands),
		StartedAt: &now, Hits: []ScanHit{}, AWG: awgInfo,
	}
	ctx, cancel := context.WithCancel(context.Background())
	sc.cancel = cancel
	sc.mu.Unlock()

	jobs := make(chan endpoint)
	var wg sync.WaitGroup
	tick := time.NewTicker(time.Second / time.Duration(p.PPS))
	for i := 0; i < p.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				res, err := probeOne(ctx, ep, id, opts)
				sc.mu.Lock()
				sc.state.Done++
				if err == nil && passFilters(p, res) {
					insertSortedHit(&sc.state.Hits, ScanHit{
						Endpoint: ep.String(),
						RTTMs:    res.HandshakeMs, PingMs: res.PingMs,
						Colo: res.Colo, Loc: res.Loc, TgOK: res.TgOK,
					})
				}
				stop := len(sc.state.Hits) >= p.MaxHits
				sc.mu.Unlock()
				if stop {
					cancel()
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ep := range cands {
			select {
			case <-ctx.Done():
				return
			case jobs <- ep:
			}
		}
	}()
	go func() {
		wg.Wait()
		tick.Stop()
		sc.mu.Lock()
		sc.state.Running = false
		sc.cancel = nil
		sc.mu.Unlock()
	}()
	return nil
}

// Stop останавливает скан, если он идёт.
func (sc *Scanner) Stop() {
	sc.mu.Lock()
	cancel := sc.cancel
	sc.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// State — снимок состояния для API.
func (sc *Scanner) State() ScanState {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := sc.state
	out.Hits = append([]ScanHit{}, sc.state.Hits...)
	return out
}

// ScanHitString — представление попадания в журнале.
func (h ScanHit) String() string { return fmt.Sprintf("%s (%d мс)", h.Endpoint, h.RTTMs) }
