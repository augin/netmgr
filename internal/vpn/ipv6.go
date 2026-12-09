package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// ipv6Disabled сообщает, отключён ли IPv6 в системе. Проверяются и
// глобальная установка, и умолчание для новых интерфейсов: туннель,
// созданный при выключенном IPv6, не получит адреса IPv6 вообще.
func ipv6Disabled() bool {
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		return true // IPv6 отсутствует в ядре
	}
	for _, path := range []string{
		"/proc/sys/net/ipv6/conf/all/disable_ipv6",
		"/proc/sys/net/ipv6/conf/default/disable_ipv6",
	} {
		data, err := os.ReadFile(path)
		if err == nil && strings.TrimSpace(string(data)) == "1" {
			return true
		}
	}
	return false
}

var (
	ipv6AddrRe = regexp.MustCompile(`(^|[,\s])(\S*:)\S*`) // адрес с двоеточием — IPv6
	cmdIPv6Re  = regexp.MustCompile(`^\s*ip\s+-6\b`)
)

// keepIPv4List оставляет в списке адресов/сетей только записи IPv4.
func keepIPv4List(value string) (string, []string) {
	var kept []string
	var dropped []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if ipv6AddrRe.MatchString(item) {
			dropped = append(dropped, item)
			continue
		}
		kept = append(kept, item)
	}
	return strings.Join(kept, ", "), dropped
}

// filterIPv4 убирает из конфигурации wg-quick действия IPv6: адреса,
// AllowedIPs и команды `ip -6`. При отключённом IPv6 эти строки приводят
// к аварийному завершению wg-quick (`ip -6 address add` падает с
// «IPv6 is disabled on this device») и удалению интерфейса.
// Возвращает отфильтрованный текст и список пропущенных действий.
func filterIPv4(conf string) (string, []string) {
	var out []string
	var skipped []string

	for _, line := range strings.Split(conf, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "[") {
			out = append(out, line)
			continue
		}

		key, value := splitKV(trimmed)
		if key == "" {
			out = append(out, line)
			continue
		}
		switch strings.ToLower(key) {
		case "address", "allowedips":
			kept, dropped := keepIPv4List(value)
			for _, d := range dropped {
				skipped = append(skipped, key+" "+d)
			}
			if kept == "" {
				continue // строка стала пустой — не нужна
			}
			out = append(out, key+" = "+kept)
		case "preup", "postup", "predown", "postdown":
			if cmdIPv6Re.MatchString(value) {
				skipped = append(skipped, "команда: "+value)
				continue
			}
			out = append(out, line)
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n"), skipped
}

// filteredConfig пишет во временный каталог конфигурацию без действий
// IPv6. Имя файла сохраняется: wg-quick выводит имя интерфейса из имени
// файла конфигурации.
func filteredConfig(kind, id string) (path string, cleanup func(), err error) {
	data, err := os.ReadFile(filepath.Join(Dir(kind), id+".conf"))
	if err != nil {
		return "", nil, fmt.Errorf("чтение конфигурации %s: %w", id, err)
	}
	filtered, skipped := filterIPv4(string(data))
	_ = skipped

	dir, err := os.MkdirTemp("", "netmgr-vpn-")
	if err != nil {
		return "", nil, fmt.Errorf("создание временного каталога: %w", err)
	}
	path = filepath.Join(dir, id+".conf")
	if err := os.WriteFile(path, []byte(filtered), 0600); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("запись временной конфигурации: %w", err)
	}
	return path, func() { os.RemoveAll(dir) }, nil
}

// runQuick выполняет wg-quick/awg-quick. При отключённом IPv6
// используется конфигурация без действий IPv6.
func runQuick(kind, id, action string) (string, error) {
	quick, _ := Binaries(kind)
	if !ifaceRe.MatchString(id) {
		return "", fmt.Errorf("недопустимое имя интерфейса %q", id)
	}

	var skipped []string
	target := id
	if ipv6Disabled() {
		data, err := os.ReadFile(filepath.Join(Dir(kind), id+".conf"))
		if err != nil {
			return "", fmt.Errorf("чтение конфигурации %s: %w", id, err)
		}
		_, skipped = filterIPv4(string(data))
		path, cleanup, err := filteredConfig(kind, id)
		if err != nil {
			return "", err
		}
		defer cleanup()
		target = path
	}

	out, err := exec.Command(quick, action, target).CombinedOutput()
	log := string(out)
	if len(skipped) > 0 {
		log += "\nПропущено (IPv6 отключён в системе):\n"
		for _, s := range skipped {
			log += "  - " + s + "\n"
		}
	}
	if err != nil {
		return log, fmt.Errorf("%s %s %s: %s", quick, action, id, strings.TrimSpace(string(out)))
	}
	return log, nil
}
