package server

// Буфер замеров для графиков «Мониторинга». Замеры собирает сама служба
// с постоянным шагом, независимо от открытых страниц: после перезагрузки
// страницы графики продолжаются с прежней историей, а не начинаются
// с нуля.

import (
	"sync"
	"time"

	"netmgr/internal/netif"
	"netmgr/internal/sysinfo"
)

// trafficRate — скорости интерфейса в бит/с для графика.
type trafficRate struct {
	RxRate float64 `json:"rxRate"`
	TxRate float64 `json:"txRate"`
}

// trafficSample — один замер: скорости интерфейсов и загрузка системы.
// Поля совпадают с тем, что страница собирала сама.
type trafficSample struct {
	T      float64                `json:"t"`
	Ifaces map[string]trafficRate `json:"ifaces"`
	CPUPct *float64               `json:"cpuPct"`
	MemPct *float64               `json:"memPct"`
}

// trafficHistoryLimit — глубина буфера: 120 замеров × 3 с ≈ 6 минут,
// как окно графика на странице.
const trafficHistoryLimit = 120

// trafficHistory — кольцевой буфер замеров вместе со счётчиками
// прошлого замера (из них считаются скорости и загрузка).
type trafficHistory struct {
	mu      sync.Mutex
	samples []trafficSample

	prevT      float64
	prevIfaces map[string][2]uint64 // rx, tx
	prevCPU    [2]uint64            // total, idle
	hasPrev    bool

	// Источники данных; в тестах подменяются.
	netCounters func() (map[string][2]uint64, error)
	cpuCounters func() (uint64, uint64, error)
	memCounters func() (uint64, uint64, error)
	now         func() time.Time
}

// newTrafficHistory создаёт буфер; счётчики интерфейсов берутся из
// указанного источника (в тестах подменяются).
func newTrafficHistory(live *netif.Live) *trafficHistory {
	return &trafficHistory{
		netCounters: netCountersOf(live),
		cpuCounters: sysinfo.CPU,
		memCounters: sysinfo.Memory,
		now:         time.Now,
	}
}

// netCountersOf — счётчики принятых и переданных байт по интерфейсам.
func netCountersOf(live *netif.Live) func() (map[string][2]uint64, error) {
	return func() (map[string][2]uint64, error) {
		ifaces, err := live.Interfaces(nil)
		if err != nil {
			return nil, err
		}
		out := make(map[string][2]uint64, len(ifaces))
		for _, iface := range hideLoopback(ifaces) {
			st, err := sysinfo.GetNetStats(iface.Name)
			if err != nil {
				continue
			}
			out[iface.Name] = [2]uint64{st.RxBytes, st.TxBytes}
		}
		return out, nil
	}
}

// trafficLoop собирает замеры для графиков, пока служба работает:
// страница получает готовую историю и не начинает графики с нуля.
func (s *Server) trafficLoop(stop <-chan struct{}) {
	s.traffic.collect()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.traffic.collect()
		}
	}
}

// collect делает один замер и кладёт его в буфер.
func (h *trafficHistory) collect() {
	ts := float64(h.now().UnixNano()) / 1e9

	ifaces, err := h.netCounters()
	if err != nil || ifaces == nil {
		ifaces = map[string][2]uint64{}
	}
	cpuTotal, cpuIdle, cpuErr := h.cpuCounters()
	memTotal, memAvailable, memErr := h.memCounters()

	s := trafficSample{T: ts, Ifaces: map[string]trafficRate{}}

	h.mu.Lock()
	defer h.mu.Unlock()

	dt := ts - h.prevT
	if h.hasPrev && dt > 0 {
		for name, cur := range ifaces {
			prev := h.prevIfaces[name]
			s.Ifaces[name] = trafficRate{
				RxRate: rate(cur[0], prev[0], dt),
				TxRate: rate(cur[1], prev[1], dt),
			}
		}
		if cpuErr == nil {
			dTotal := counterDelta(cpuTotal, h.prevCPU[0])
			dIdle := counterDelta(cpuIdle, h.prevCPU[1])
			if dTotal > 0 {
				pct := clampPct((1 - dIdle/dTotal) * 100)
				s.CPUPct = &pct
			}
		}
	}
	if memErr == nil && memTotal > 0 {
		pct := clampPct((1 - float64(memAvailable)/float64(memTotal)) * 100)
		s.MemPct = &pct
	}

	h.prevT = ts
	h.prevIfaces = ifaces
	if cpuErr == nil {
		h.prevCPU = [2]uint64{cpuTotal, cpuIdle}
	}
	h.hasPrev = true

	h.samples = append(h.samples, s)
	if len(h.samples) > trafficHistoryLimit {
		h.samples = h.samples[len(h.samples)-trafficHistoryLimit:]
	}
}

// snapshot возвращает копию буфера замеров — для ответа API.
func (h *trafficHistory) snapshot() []trafficSample {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]trafficSample, len(h.samples))
	copy(out, h.samples)
	return out
}

// rate — скорость в бит/с по разнице счётчиков за dt секунд.
func rate(cur, prev uint64, dt float64) float64 {
	return counterDelta(cur, prev) * 8 / dt
}

// counterDelta — прирост счётчика; при сбросе счётчика — 0.
func counterDelta(cur, prev uint64) float64 {
	if cur < prev {
		return 0
	}
	return float64(cur - prev)
}

// clampPct ограничивает проценты диапазоном 0…100.
func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
