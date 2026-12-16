package warp

// Подбор маскировки (find-junk): случайный перебор Jc/Jmin/Jmax и
// профиля сигнатуры по выборке адресов WARP — порт логики findjunk.go
// из awg-manager (MIT).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"netmgr/internal/signature"
)

// Диапазоны случайной генерации (как в awg-manager): Jc 4–6,
// Jmin 10–50, Jmax = Jmin + 20..100 байт.
const (
	fjJcMin, fjJcMax     = 4, 6
	fjSizeMin, fjSizeMax = 10, 50
	fjSpanMin, fjSpanMax = 20, 100

	fjDefaultAttempts  = 10
	fjMaxAttempts      = 30
	fjDefaultThreshold = 95
	fjDefaultPerSubnet = 2
	fjMaxPerSubnet     = 5
	fjTimeoutMs        = 1500
	fjConcurrency      = 24
)

// FindJunkParams — параметры запуска подбора.
type FindJunkParams struct {
	Profile   string   `json:"profile"`            // "random" (по умолчанию), профиль или "none"
	Preset    string   `json:"preset"`             // пул доменов I1: "" | "ru_whitelist" | "cdn"
	Attempts  int      `json:"attempts"`           // 1..30 (по умолчанию 10)
	Threshold int      `json:"threshold"`          // 50..100, % (по умолчанию 95)
	PerSubnet int      `json:"per_subnet"`         // 1..5 адресов на подсеть (по умолчанию 2)
	Iface     string   `json:"ifname"`             // интерфейс выхода
	Prefixes  []string `json:"prefixes,omitempty"` // для тестов
	Ports     []int    `json:"ports,omitempty"`    // для тестов
}

// FJAttempt — результат одной попытки подбора.
type FJAttempt struct {
	N       int    `json:"n"`
	Profile string `json:"profile"`
	Domain  string `json:"domain"`
	Jc      int    `json:"jc"`
	Jmin    int    `json:"jmin"`
	Jmax    int    `json:"jmax"`
	Hits    int    `json:"hits"`
	Total   int    `json:"total"`
	Pct     int    `json:"pct"`
}

// FJState — состояние подбора для API.
type FJState struct {
	Running   bool        `json:"running"`
	Profile   string      `json:"profile"`
	Threshold int         `json:"threshold"`
	Attempts  []FJAttempt `json:"attempts"`
	Best      int         `json:"best"` // индекс лучшей попытки, -1 — нет
	Error     string      `json:"error,omitempty"`
}

// withDefaults подставляет умолчания и проверяет параметры.
func (p FindJunkParams) withDefaults() (FindJunkParams, error) {
	p.Profile = strings.ToLower(strings.TrimSpace(p.Profile))
	if p.Profile == "" {
		p.Profile = "random"
	}
	if p.Profile != "random" && p.Profile != "none" &&
		signature.CanonicalProtocol(p.Profile) == "" {
		return p, fmt.Errorf("неизвестный профиль сигнатуры: %s", p.Profile)
	}
	if p.Attempts <= 0 {
		p.Attempts = fjDefaultAttempts
	}
	if p.Attempts > fjMaxAttempts {
		p.Attempts = fjMaxAttempts
	}
	if p.Threshold <= 0 {
		p.Threshold = fjDefaultThreshold
	}
	if p.Threshold < 50 {
		p.Threshold = 50
	}
	if p.Threshold > 100 {
		p.Threshold = 100
	}
	if p.PerSubnet <= 0 {
		p.PerSubnet = fjDefaultPerSubnet
	}
	if p.PerSubnet > fjMaxPerSubnet {
		p.PerSubnet = fjMaxPerSubnet
	}
	if p.Preset != "" {
		canon := signature.CanonicalHostPreset(p.Preset)
		if canon == "" {
			return p, fmt.Errorf("неизвестный пул доменов: %s", p.Preset)
		}
		p.Preset = canon
	}
	return p, nil
}

// buildFJSample — выборка для попытки: по perSubnet случайных адреса
// из каждого префикса; первый адрес каждого префикса — на основном
// порту WARP (2408/500/1701/4500), как в awg-manager.
func buildFJSample(prefixes []string, perSubnet int, ports []int) []endpoint {
	if len(prefixes) == 0 {
		prefixes = DefaultPrefixes
	}
	custom := len(ports) > 0
	if !custom {
		ports = DefaultPorts
	}
	primary := []int{2408, 500, 1701, 4500}
	seen := make(map[endpoint]bool, len(prefixes)*perSubnet)
	out := make([]endpoint, 0, len(prefixes)*perSubnet)
	for _, cidr := range prefixes {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil || ipnet.IP.To4() == nil {
			continue
		}
		base := binary.BigEndian.Uint32(ipnet.IP.To4())
		ones, _ := ipnet.Mask.Size()
		for i := 0; i < perSubnet; i++ {
			var port int
			if custom {
				port = ports[rand.Intn(len(ports))]
			} else if i == 0 {
				port = primary[rand.Intn(len(primary))]
			} else {
				port = ports[rand.Intn(len(ports))]
			}
			// В /31–/32 адрес один — случайный хост не добавляем.
			host := uint32(0)
			if ones < 31 {
				host = uint32(1 + rand.Intn(254))
			}
			var ep endpoint
			binary.BigEndian.PutUint32(ep.ip[:], base+host)
			ep.port = port
			if seen[ep] {
				continue
			}
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

// probeSample проверяет выборку одним набором параметров и возвращает
// число попаданий.
func probeSample(ctx context.Context, sample []endpoint, id *hsIdentity,
	opts probeOpts) int {
	jobs := make(chan endpoint)
	var mu sync.Mutex
	hits := 0
	var wg sync.WaitGroup
	workers := fjConcurrency
	if len(sample) < workers {
		workers = len(sample)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range jobs {
				if ctx.Err() != nil {
					return
				}
				if _, err := probeOne(ctx, ep, id, opts); err == nil {
					mu.Lock()
					hits++
					mu.Unlock()
				}
			}
		}()
	}
	for _, ep := range sample {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return hits
		case jobs <- ep:
		}
	}
	close(jobs)
	wg.Wait()
	return hits
}

// FindJunkStart запускает фоновый подбор маскировки.
func (sc *Scanner) FindJunkStart(acct *Account, params FindJunkParams) error {
	if acct == nil || acct.PrivateKey == "" || acct.PeerPublicKey == "" {
		return errors.New("нет учётной записи WARP — зарегистрируйте её")
	}
	p, err := params.withDefaults()
	if err != nil {
		return err
	}
	id, err := newHSIdentity(acct.PrivateKey, acct.PeerPublicKey, acct.ClientID)
	if err != nil {
		return err
	}
	if p.Iface != "" {
		if _, err := net.InterfaceByName(p.Iface); err != nil {
			return fmt.Errorf("интерфейс выхода %q не найден", p.Iface)
		}
	}
	sample := buildFJSample(p.Prefixes, p.PerSubnet, p.Ports)
	if len(sample) == 0 {
		return errors.New("пустая выборка адресов: проверьте префиксы")
	}

	sc.mu.Lock()
	scanRunning := sc.state.Running
	sc.mu.Unlock()
	if scanRunning {
		return errors.New("сначала остановите скан")
	}

	sc.fjMu.Lock()
	if sc.fjState.Running {
		sc.fjMu.Unlock()
		return errors.New("подбор уже идёт")
	}
	sc.fjState = FJState{
		Running: true, Profile: p.Profile, Threshold: p.Threshold,
		Attempts: []FJAttempt{}, Best: -1,
	}
	base := probeOpts{
		ifname: p.Iface, timeout: fjTimeoutMs * time.Millisecond,
		traceHost: innerTraceHost, traceIP: resolveTraceIP(),
	}
	base.src, _ = addr4(strings.SplitN(acct.AddressV4, "/", 2)[0])
	ctx, cancel := context.WithCancel(context.Background())
	sc.fjCancel = cancel
	sc.fjMu.Unlock()

	go sc.fjRun(ctx, id, p, sample, base)
	return nil
}

// fjRun — цикл попыток: генерация параметров, проверка выборки,
// запись результата; остановка по порогу или отмене.
func (sc *Scanner) fjRun(ctx context.Context, id *hsIdentity,
	p FindJunkParams, sample []endpoint, base probeOpts) {
	defer func() {
		sc.fjMu.Lock()
		sc.fjState.Running = false
		sc.fjCancel = nil
		sc.fjMu.Unlock()
		// Автоподбор: после подбора стартует отложенный скан.
		sc.fjComplete()
	}()

	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	// Пул доменов пресета перемешивается и раздаётся по попыткам.
	var pool []string
	if p.Preset != "" {
		if list, ok := signature.PresetDomains(p.Preset); ok {
			pool = append(pool, list...)
			r.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		}
	}

	bestIdx := -1
	for n := 1; n <= p.Attempts; n++ {
		if ctx.Err() != nil {
			break
		}
		// Параметры попытки — диапазоны awg-manager.
		jc := fjJcMin + r.Intn(fjJcMax-fjJcMin+1)
		jmin := fjSizeMin + r.Intn(fjSizeMax-fjSizeMin+1)
		jmax := jmin + fjSpanMin + r.Intn(fjSpanMax-fjSpanMin+1)
		prof := p.Profile
		if prof == "random" {
			prof = signature.Profiles[r.Intn(len(signature.Profiles))]
		}
		domOpts := signature.GenerateOptions{}
		if len(pool) > 0 {
			domOpts.Domain = pool[(n-1)%len(pool)]
		}
		opts := base
		opts.pre = probePre{jc: jc, jmin: jmin, jmax: jmax}
		domain := ""
		if prof != "none" {
			res, err := signature.GenerateWithOptions(prof, domOpts)
			if err != nil {
				sc.fjSetErr(err)
				return
			}
			for _, cps := range []string{res.Packets.I1, res.Packets.I2, res.Packets.I3,
				res.Packets.I4, res.Packets.I5} {
				raw, err := signature.CPSToRaw(cps)
				if err != nil {
					sc.fjSetErr(err)
					return
				}
				if len(raw) > 0 {
					opts.pre.sig = append(opts.pre.sig, raw)
				}
			}
			domain = res.Domain
		}

		hits := probeSample(ctx, sample, id, opts)
		if ctx.Err() != nil {
			break
		}
		total := len(sample)
		pct := 0
		if total > 0 {
			pct = hits * 100 / total
		}
		at := FJAttempt{
			N: n, Profile: prof, Domain: domain,
			Jc: jc, Jmin: jmin, Jmax: jmax,
			Hits: hits, Total: total, Pct: pct,
		}
		sc.fjMu.Lock()
		sc.fjState.Attempts = append(sc.fjState.Attempts, at)
		if bestIdx < 0 || at.Hits > sc.fjState.Attempts[bestIdx].Hits ||
			(at.Hits == sc.fjState.Attempts[bestIdx].Hits &&
				at.Pct > sc.fjState.Attempts[bestIdx].Pct) {
			bestIdx = len(sc.fjState.Attempts) - 1
			sc.fjState.Best = bestIdx
		}
		stop := pct >= p.Threshold
		sc.fjMu.Unlock()
		if stop {
			break
		}
	}
}

// fjSetErr фиксирует ошибку подбора в состоянии — завершённые попытки
// при этом сохраняются.
func (sc *Scanner) fjSetErr(err error) {
	sc.fjMu.Lock()
	defer sc.fjMu.Unlock()
	sc.fjState.Error = err.Error()
}

// FindJunkState — снимок состояния подбора.
func (sc *Scanner) FindJunkState() FJState {
	sc.fjMu.Lock()
	defer sc.fjMu.Unlock()
	out := sc.fjState
	out.Attempts = append([]FJAttempt{}, sc.fjState.Attempts...)
	return out
}

// FindJunkStop останавливает подбор, если он идёт.
func (sc *Scanner) FindJunkStop() {
	sc.fjMu.Lock()
	cancel := sc.fjCancel
	sc.fjMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// fjComplete — запуск отложенного скана с лучшим набором параметров
// после окончания автоподбора (тумблер «Автоподбор обфускации»).
func (sc *Scanner) fjComplete() {
	sc.pendingMu.Lock()
	pending := sc.pending
	sc.pending = nil
	sc.pendingMu.Unlock()
	if pending == nil {
		return
	}
	// Автоподбор выключен всегда — иначе зацикливание. Найденные
	// параметры используются только для скана: активную обфускацию
	// и туннели подбор не меняет (это делают явно: «Сохранить»,
	// «Применить» и «Подменить»).
	pending.params.Autopick = false
	fj := sc.FindJunkState()
	if fj.Best >= 0 && fj.Best < len(fj.Attempts) {
		best := fj.Attempts[fj.Best]
		pending.params.Profile = best.Profile
		pending.params.Domain = best.Domain
		pending.params.Jc = best.Jc
		pending.params.Jmin = best.Jmin
		pending.params.Jmax = best.Jmax
	}
	if err := sc.Start(pending.acct, pending.params); err != nil {
		sc.fjSetErr(fmt.Errorf("скан после подбора не запустился: %w", err))
	}
}
