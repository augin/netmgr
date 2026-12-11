// Package sysctlx: управление параметрами ядра, связанными с маршрутизацией.
package sysctlx

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ForwardProc — путь к текущему значению IP-форвардинга.
const ForwardProc = "/proc/sys/net/ipv4/ip_forward"

// ConntrackAcctProc — путь к признаку учёта трафика потоков conntrack.
const ConntrackAcctProc = "/proc/sys/net/netfilter/nf_conntrack_acct"

// Forwarding возвращает текущее состояние IP-форвардинга.
func Forwarding() (bool, error) {
	data, err := os.ReadFile(ForwardProc)
	if err != nil {
		return false, fmt.Errorf("чтение %s: %w", ForwardProc, err)
	}
	return strings.TrimSpace(string(data)) == "1", nil
}

// ConntrackAcct включён ли учёт байт и пакетов потоков conntrack.
func ConntrackAcct() (bool, error) {
	data, err := os.ReadFile(ConntrackAcctProc)
	if err != nil {
		return false, fmt.Errorf("чтение %s: %w", ConntrackAcctProc, err)
	}
	return strings.TrimSpace(string(data)) == "1", nil
}

// SetConntrackAcct включает учёт трафика потоков: без него мониторинг
// маршрутизации видит соединения, но не байты. Значение сохраняется
// в sysctl-файле; ядро без conntrack не считается ошибкой.
func SetConntrackAcct(persistFile string) error {
	if _, err := os.Stat(ConntrackAcctProc); err != nil {
		return nil
	}
	if err := os.WriteFile(ConntrackAcctProc, []byte("1\n"), 0644); err != nil {
		return fmt.Errorf("изменение %s: %w", ConntrackAcctProc, err)
	}
	if persistFile == "" {
		return nil
	}
	return upsertSysctl(persistFile, map[string]string{"net.netfilter.nf_conntrack_acct": "1"})
}

// SetForwarding переключает IP-форвардинг и сохраняет значение в sysctl-файле,
// чтобы оно восстанавливалось после перезагрузки.
func SetForwarding(enabled bool, persistFile string) error {
	value := "0"
	if enabled {
		value = "1"
	}
	if err := os.WriteFile(ForwardProc, []byte(value+"\n"), 0644); err != nil {
		return fmt.Errorf("изменение %s: %w", ForwardProc, err)
	}
	if persistFile == "" {
		return nil
	}
	return upsertSysctl(persistFile, map[string]string{"net.ipv4.ip_forward": value})
}

const (
	ipv6DisableAll     = "/proc/sys/net/ipv6/conf/all/disable_ipv6"
	ipv6DisableDefault = "/proc/sys/net/ipv6/conf/default/disable_ipv6"
)

// IPv6Supported проверяет, поддерживается ли IPv6 ядром.
func IPv6Supported() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

// IPv6Enabled возвращает состояние IPv6 (true — включён).
func IPv6Enabled() (bool, error) {
	data, err := os.ReadFile(ipv6DisableAll)
	if err != nil {
		return false, fmt.Errorf("чтение %s: %w", ipv6DisableAll, err)
	}
	return strings.TrimSpace(string(data)) == "0", nil
}

// SetIPv6 включает или отключает IPv6 на всех интерфейсах и сохраняет
// значение в sysctl-файле.
func SetIPv6(enabled bool, persistFile string) error {
	value := "1" // disable_ipv6
	if enabled {
		value = "0"
	}
	for _, path := range []string{ipv6DisableAll, ipv6DisableDefault} {
		if err := os.WriteFile(path, []byte(value+"\n"), 0644); err != nil {
			return fmt.Errorf("изменение %s: %w", path, err)
		}
	}
	if persistFile == "" {
		return nil
	}
	return upsertSysctl(persistFile, map[string]string{
		"net.ipv6.conf.all.disable_ipv6":     value,
		"net.ipv6.conf.default.disable_ipv6": value,
	})
}

// upsertSysctl сохраняет пары «ключ = значение» в sysctl-файле,
// не трогая посторонние строки и комментарии.
func upsertSysctl(path string, entries map[string]string) error {
	existing := ""
	if data, err := os.ReadFile(path); err == nil {
		existing = string(data)
	}

	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		key := ""
		if idx := strings.IndexAny(trimmed, "= "); idx > 0 {
			key = strings.TrimSpace(trimmed[:idx])
		}
		if value, ok := entries[key]; ok {
			out = append(out, fmt.Sprintf("%s = %s", key, value))
			seen[key] = true
			continue
		}
		out = append(out, line)
	}
	// Недостающие ключи добавляем в конец в определённом порядке.
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !seen[key] {
			out = append(out, fmt.Sprintf("%s = %s", key, entries[key]))
		}
	}

	content := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	if !strings.Contains(content, "netmgr") {
		content = "# Управляется netmgr — не редактируйте вручную\n" + content
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return fmt.Errorf("запись %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("сохранение %s: %w", path, err)
	}
	return nil
}

// ReadValue читает произвольный параметр /proc/sys (безопасно для чтения).
func ReadValue(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// FormatBool — вспомогательное преобразование.
func FormatBool(v bool) string { return strconv.FormatBool(v) }
