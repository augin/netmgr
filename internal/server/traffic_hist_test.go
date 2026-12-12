package server

import (
	"math"
	"net/http"
	"testing"
	"time"
)

// testHistory — буфер с фиктивными источниками данных.
type testHistory struct {
	h     *trafficHistory
	now   time.Time
	nets  map[string][2]uint64
	cpu   [2]uint64
	mem   [2]uint64
	cpuOK bool
	memOK bool
}

func newTestHistory() *testHistory {
	th := &testHistory{
		now:   time.Unix(1000, 0),
		nets:  map[string][2]uint64{"eth0": {1000, 2000}},
		cpu:   [2]uint64{1000, 900},
		mem:   [2]uint64{1000, 250},
		cpuOK: true,
		memOK: true,
	}
	th.h = newTrafficHistory(nil)
	th.h.now = func() time.Time { return th.now }
	th.h.netCounters = func() (map[string][2]uint64, error) {
		out := make(map[string][2]uint64, len(th.nets))
		for k, v := range th.nets {
			out[k] = v
		}
		return out, nil
	}
	th.h.cpuCounters = func() (uint64, uint64, error) {
		if !th.cpuOK {
			return 0, 0, errTest("cpu недоступен")
		}
		return th.cpu[0], th.cpu[1], nil
	}
	th.h.memCounters = func() (uint64, uint64, error) {
		if !th.memOK {
			return 0, 0, errTest("память недоступна")
		}
		return th.mem[0], th.mem[1], nil
	}
	return th
}

type errTest string

func (e errTest) Error() string { return string(e) }

func almostEqual(a, b float64) bool { return math.Abs(a-b) < 0.001 }

func TestTrafficHistoryRates(t *testing.T) {
	th := newTestHistory()
	th.h.collect() // первый замер — база счётчиков
	th.now = th.now.Add(3 * time.Second)
	th.nets["eth0"] = [2]uint64{1000 + 375, 2000 + 750}
	th.cpu = [2]uint64{1100, 970} // dTotal=100, dIdle=70 → 30%
	th.h.collect()

	samples := th.h.snapshot()
	if len(samples) != 2 {
		t.Fatalf("замеров: %d", len(samples))
	}
	// Первый замер — база: скоростей ещё нет.
	if len(samples[0].Ifaces) != 0 || samples[0].CPUPct != nil {
		t.Errorf("первый замер должен быть базой: %+v", samples[0])
	}
	// Второй: 375 байт за 3 с = 1000 бит/с, 750 байт = 2000 бит/с.
	r := samples[1].Ifaces["eth0"]
	if !almostEqual(r.RxRate, 1000) || !almostEqual(r.TxRate, 2000) {
		t.Errorf("скорости: %+v, ожидались 1000/2000", r)
	}
	if samples[1].CPUPct == nil || !almostEqual(*samples[1].CPUPct, 30) {
		t.Errorf("загрузка CPU: %v, ожидалась 30", samples[1].CPUPct)
	}
	if samples[1].MemPct == nil || !almostEqual(*samples[1].MemPct, 75) {
		t.Errorf("загрузка памяти: %v, ожидалась 75", samples[1].MemPct)
	}
}

func TestTrafficHistoryCounterReset(t *testing.T) {
	th := newTestHistory()
	th.h.collect()
	th.now = th.now.Add(3 * time.Second)
	th.nets["eth0"] = [2]uint64{10, 20} // счётчики сброшены
	th.cpu = [2]uint64{5, 5}
	th.h.collect()

	samples := th.h.snapshot()
	r := samples[1].Ifaces["eth0"]
	if r.RxRate != 0 || r.TxRate != 0 {
		t.Errorf("после сброса счётчиков скорости должны быть нулевыми: %+v", r)
	}
	if samples[1].CPUPct != nil {
		t.Errorf("после сброса счётчиков CPU загрузка не вычисляется: %v", *samples[1].CPUPct)
	}
}

func TestTrafficHistoryLimit(t *testing.T) {
	th := newTestHistory()
	for i := 0; i < trafficHistoryLimit+10; i++ {
		th.now = th.now.Add(3 * time.Second)
		th.h.collect()
	}
	samples := th.h.snapshot()
	if len(samples) != trafficHistoryLimit {
		t.Fatalf("в буфере: %d, ожидалось %d", len(samples), trafficHistoryLimit)
	}
	// В буфере остаются последние замеры.
	if samples[len(samples)-1].T != float64(th.now.UnixNano())/1e9 {
		t.Errorf("последний замер не из конца буфера")
	}
}

// TestTrafficSamplesAPI — /api/traffic отдаёт историю замеров: страница
// наполняет графики после перезагрузки.
func TestTrafficSamplesAPI(t *testing.T) {
	e := newTestEnv(t)
	th := newTestHistory()
	e.srv.traffic = th.h
	th.h.collect()
	th.now = th.now.Add(3 * time.Second)
	th.nets["eth0"] = [2]uint64{1000 + 375, 2000 + 750}
	th.h.collect()

	status, out := e.do("GET", "/api/traffic", nil)
	if status != http.StatusOK {
		t.Fatalf("traffic: %d %v", status, out)
	}
	raw, ok := out["samples"].([]any)
	if !ok {
		t.Fatalf("нет истории замеров: %v", out)
	}
	if len(raw) != 2 {
		t.Fatalf("замеров в ответе: %d", len(raw))
	}
	s := raw[1].(map[string]any)
	ifaces := s["ifaces"].(map[string]any)
	r := ifaces["eth0"].(map[string]any)
	if !almostEqual(r["rxRate"].(float64), 1000) || !almostEqual(r["txRate"].(float64), 2000) {
		t.Errorf("скорости в ответе: %v", r)
	}
	if _, ok := s["t"].(float64); !ok {
		t.Errorf("нет времени замера: %v", s)
	}
}
