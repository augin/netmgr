// Package netroute: статические маршруты (ip route) с сохранением.
package netroute

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Route — статический маршрут.
type Route struct {
	ID          string `json:"id"`
	Name        string `json:"name"` // описание (как в Keenetic)
	Enabled     bool   `json:"enabled"`
	Destination string `json:"destination"` // сеть назначения: CIDR или "default"
	Gateway     string `json:"gateway"`     // шлюз (необязательно)
	Interface   string `json:"interface"`   // интерфейс (необязательно)
	Metric      int    `json:"metric"`
}

var (
	ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
)

// NewID создаёт идентификатор маршрута.
func NewID() string {
	return fmt.Sprintf("rt-%d", time.Now().UnixNano()%1_000_000_000)
}

// Validate проверяет маршрут.
func (r *Route) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("не задано название маршрута")
	}
	if len(r.Name) > 64 || strings.ContainsAny(r.Name, "\n\r\"") {
		return fmt.Errorf("недопустимое название маршрута")
	}
	if r.Destination == "" {
		return fmt.Errorf("укажите сеть назначения")
	}
	if r.Destination != "default" {
		if _, _, err := net.ParseCIDR(r.Destination); err != nil {
			return fmt.Errorf("сеть назначения должна быть в формате IP/префикс (например 10.0.0.0/8) или default")
		}
		if r.Gateway != "" {
			gw := net.ParseIP(r.Gateway)
			if gw == nil {
				return fmt.Errorf("некорректный шлюз %q", r.Gateway)
			}
			_, dest, _ := net.ParseCIDR(r.Destination)
			if dest != nil && (dest.IP.To4() == nil) != (gw.To4() == nil) {
				return fmt.Errorf("шлюз должен быть из того же семейства, что и сеть назначения")
			}
		}
	}
	if r.Gateway == "" && r.Interface == "" {
		return fmt.Errorf("укажите шлюз или интерфейс")
	}
	if r.Interface != "" && !ifaceNameRe.MatchString(r.Interface) {
		return fmt.Errorf("недопустимое имя интерфейса %q", r.Interface)
	}
	if r.Metric < 0 || r.Metric > 4294967295 {
		return fmt.Errorf("метрика должна быть в диапазоне 0–4294967295")
	}
	return nil
}

// Key возвращает ключ маршрута (для сравнения применённых наборов).
func (r *Route) Key() string {
	return strings.Join([]string{r.Destination, r.Gateway, r.Interface, strconv.Itoa(r.Metric)}, "|")
}

// args возвращает аргументы ip route для команды replace/del.
func (r *Route) args(verb string) []string {
	args := []string{"route", verb, r.Destination}
	if r.Gateway != "" {
		args = append(args, "via", r.Gateway)
	}
	if r.Interface != "" {
		args = append(args, "dev", r.Interface)
	}
	if r.Metric > 0 {
		args = append(args, "metric", strconv.Itoa(r.Metric))
	}
	return args
}

// Apply приводит системные маршруты в соответствие списку: новые и
// изменённые добавляются (ip route replace), исчезнувшие — удаляются.
// Возвращает применённые маршруты и текст вывода.
func Apply(current, wanted []Route) (applied []Route, output string, err error) {
	var lines []string

	// Удаление маршрутов, которых больше нет в списке.
	for _, old := range current {
		if old.Key() == "" {
			continue
		}
		keep := false
		for _, r := range wanted {
			if r.Key() == old.Key() {
				keep = true
				break
			}
		}
		if keep {
			continue
		}
		out, delErr := runIP(old.args("del")...)
		lines = append(lines, out)
		if delErr != nil {
			lines = append(lines, fmt.Sprintf("(маршрут %s уже отсутствовал)", old.Destination))
		}
	}

	// Установка включённых маршрутов.
	for _, r := range wanted {
		out, applyErr := runIP(r.args("replace")...)
		lines = append(lines, out)
		if applyErr != nil {
			return applied, strings.Join(lines, "\n"),
				fmt.Errorf("маршрут %s: %w", r.Destination, applyErr)
		}
		applied = append(applied, r)
	}
	return applied, strings.Join(lines, "\n"), nil
}

// ApplyOnly добавляет/обновляет маршруты без удаления (для запуска при
// загрузке и при поднятии интерфейсов).
func ApplyOnly(wanted []Route) (string, error) {
	var lines []string
	for _, r := range wanted {
		out, err := runIP(r.args("replace")...)
		lines = append(lines, out)
		if err != nil {
			return strings.Join(lines, "\n"), fmt.Errorf("маршрут %s: %w", r.Destination, err)
		}
	}
	return strings.Join(lines, "\n"), nil
}

func runIP(args ...string) (string, error) {
	ip := "ip"
	if p, err := exec.LookPath("ip"); err == nil {
		ip = p
	}
	out, err := exec.Command(ip, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, err
	}
	return text, nil
}

// WriteIfUpScript устанавливает скрипт if-up.d, который переприменяет
// маршруты при поднятии интерфейсов (маршруты через упавший интерфейс
// удаляются ядром и возвращаются только при его поднятии).
func WriteIfUpScript(path, binary string) error {
	content := fmt.Sprintf(`#!/bin/sh
# Управляется netmgr — не редактируйте вручную.
# Переприменение статических маршрутов при поднятии сетевого интерфейса.
[ "$IFACE" = "lo" ] && exit 0
exec %s apply-routes
`, binary)
	if err := os.MkdirAll(dirOf(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0755); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i > 0 {
		return path[:i]
	}
	return "."
}
