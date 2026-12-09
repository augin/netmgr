// Package sysinfo: сведения о системе из /proc и /sys (без внешних команд).
package sysinfo

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Uptime возвращает время работы системы.
func Uptime() (seconds float64, err error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, fmt.Errorf("чтение /proc/uptime: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, fmt.Errorf("/proc/uptime пуст")
	}
	seconds, err = strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("разбор /proc/uptime: %w", err)
	}
	return seconds, nil
}

// Load возвращает среднюю загрузку CPU за 1, 5 и 15 минут.
func Load() (load1, load5, load15 float64, err error) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0, fmt.Errorf("чтение /proc/loadavg: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("/proc/loadavg: мало полей")
	}
	if load1, err = strconv.ParseFloat(fields[0], 64); err != nil {
		return 0, 0, 0, err
	}
	if load5, err = strconv.ParseFloat(fields[1], 64); err != nil {
		return 0, 0, 0, err
	}
	if load15, err = strconv.ParseFloat(fields[2], 64); err != nil {
		return 0, 0, 0, err
	}
	return load1, load5, load15, nil
}

// Memory возвращает объём памяти в байтах: всего и доступно приложениям.
func Memory() (total, available uint64, err error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, fmt.Errorf("чтение /proc/meminfo: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, convErr := strconv.ParseUint(fields[1], 10, 64)
		if convErr != nil {
			continue
		}
		value *= 1024 // в /proc/meminfo значения в кибибайтах
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			total = value
		case "MemAvailable":
			available = value
		}
	}
	if total == 0 {
		return 0, 0, fmt.Errorf("/proc/meminfo: не найдено MemTotal")
	}
	return total, available, nil
}

// OS возвращает название операционной системы и версию ядра.
func OS() (pretty, kernel string) {
	pretty = "Linux"
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				break
			}
		}
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(data))
	}
	return pretty, kernel
}

// DNSServers возвращает DNS-серверы из resolv.conf.
func DNSServers() []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

// CPU возвращает счётчики времени CPU из /proc/stat (в тиках):
// суммарное и простой. Разница между замерами даёт загрузку в процентах.
func CPU() (total, idle uint64, err error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, fmt.Errorf("чтение /proc/stat: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:] // пропускаем имя "cpu"
		var values []uint64
		for _, f := range fields {
			v, convErr := strconv.ParseUint(f, 10, 64)
			if convErr != nil {
				break
			}
			values = append(values, v)
		}
		if len(values) < 5 {
			return 0, 0, fmt.Errorf("/proc/stat: мало полей")
		}
		for _, v := range values {
			total += v
		}
		// idle + iowait
		idle = values[3] + values[4]
		return total, idle, nil
	}
	return 0, 0, fmt.Errorf("/proc/stat: строка cpu не найдена")
}

// Conntrack возвращает число активных соединений и лимит conntrack.
// Если модуль conntrack не загружен — возвращает ошибку.
func Conntrack() (count, max uint64, err error) {
	count, err = readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	if err != nil {
		return 0, 0, err
	}
	max, err = readUint("/proc/sys/net/netfilter/nf_conntrack_max")
	if err != nil {
		return 0, 0, err
	}
	return count, max, nil
}

func readUint(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("чтение %s: %w", path, err)
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("разбор %s: %w", path, err)
	}
	return value, nil
}

// NetStats — счётчики и характеристики сетевого интерфейса.
type NetStats struct {
	RxBytes   uint64 `json:"rx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	RxErrors  uint64 `json:"rx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxErrors  uint64 `json:"tx_errors"`
	TxDropped uint64 `json:"tx_dropped"`
	// Speed — скорость линии в Мбит/с; -1, если неизвестна.
	Speed int64 `json:"speed"`
}

// GetNetStats возвращает счётчики трафика и скорость интерфейса.
func GetNetStats(dev string) (NetStats, error) {
	var st NetStats
	var err error
	if st.RxBytes, err = readCounter(dev, "rx_bytes"); err != nil {
		return st, err
	}
	if st.RxPackets, err = readCounter(dev, "rx_packets"); err != nil {
		return st, err
	}
	if st.RxErrors, err = readCounter(dev, "rx_errors"); err != nil {
		return st, err
	}
	if st.RxDropped, err = readCounter(dev, "rx_dropped"); err != nil {
		return st, err
	}
	if st.TxBytes, err = readCounter(dev, "tx_bytes"); err != nil {
		return st, err
	}
	if st.TxPackets, err = readCounter(dev, "tx_packets"); err != nil {
		return st, err
	}
	if st.TxErrors, err = readCounter(dev, "tx_errors"); err != nil {
		return st, err
	}
	if st.TxDropped, err = readCounter(dev, "tx_dropped"); err != nil {
		return st, err
	}

	st.Speed = -1
	if data, speedErr := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/speed", dev)); speedErr == nil {
		if v, convErr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); convErr == nil {
			st.Speed = v
		}
	}
	return st, nil
}

func readCounter(dev, name string) (uint64, error) {
	path := fmt.Sprintf("/sys/class/net/%s/statistics/%s", dev, name)
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("чтение %s: %w", path, err)
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("разбор %s: %w", path, err)
	}
	return value, nil
}
