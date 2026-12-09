// Package sysctlx: управление параметрами ядра, связанными с маршрутизацией.
package sysctlx

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ForwardProc — путь к текущему значению IP-форвардинга.
const ForwardProc = "/proc/sys/net/ipv4/ip_forward"

// Forwarding возвращает текущее состояние IP-форвардинга.
func Forwarding() (bool, error) {
	data, err := os.ReadFile(ForwardProc)
	if err != nil {
		return false, fmt.Errorf("чтение %s: %w", ForwardProc, err)
	}
	return strings.TrimSpace(string(data)) == "1", nil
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
	content := fmt.Sprintf("# Управляется netmgr — не редактируйте вручную\nnet.ipv4.ip_forward = %s\n", value)
	tmp := persistFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return fmt.Errorf("запись %s: %w", persistFile, err)
	}
	if err := os.Rename(tmp, persistFile); err != nil {
		return fmt.Errorf("сохранение %s: %w", persistFile, err)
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
