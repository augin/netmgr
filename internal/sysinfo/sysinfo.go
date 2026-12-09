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

// NetCounters возвращает счётчики трафика интерфейса в байтах.
func NetCounters(dev string) (rx, tx uint64, err error) {
	rx, err = readCounter(dev, "rx_bytes")
	if err != nil {
		return 0, 0, err
	}
	tx, err = readCounter(dev, "tx_bytes")
	if err != nil {
		return 0, 0, err
	}
	return rx, tx, nil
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
