package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// PeerStatus — состояние пира.
type PeerStatus struct {
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint"`
	AllowedIPs    string `json:"allowed_ips"`
	LastHandshake int64  `json:"last_handshake"` // unix-время, 0 — рукопожатия не было
	Rx            uint64 `json:"rx"`
	Tx            uint64 `json:"tx"`
	Keepalive     int    `json:"keepalive"`
}

// TunnelStatus — состояние туннеля.
type TunnelStatus struct {
	Up         bool         `json:"up"`
	PublicKey  string       `json:"public_key"`
	ListenPort int          `json:"listen_port"`
	Peers      []PeerStatus `json:"peers"`
	Message    string       `json:"message,omitempty"`
}

// Available проверяет наличие утилит и возвращает подсказку.
func Available(kind string) (bool, string) {
	quick, tool := Binaries(kind)
	if _, err := exec.LookPath(quick); err != nil {
		return false, fmt.Sprintf("не найдена утилита %s — установите пакет %s", quick, pkgName(kind))
	}
	if _, err := exec.LookPath(tool); err != nil {
		return false, fmt.Sprintf("не найдена утилита %s — установите пакет %s", tool, pkgName(kind))
	}
	return true, ""
}

func pkgName(kind string) string {
	if kind == KindAWG {
		return "amnezia-wg-tools"
	}
	return "wireguard-tools"
}

// unitName возвращает имя systemd-юнита туннеля.
func unitName(kind, id string) string {
	quick, _ := Binaries(kind)
	return quick + "@" + id + ".service"
}

// Status возвращает состояние туннеля (wg show <id> dump).
func Status(kind, id string) TunnelStatus {
	_, tool := Binaries(kind)
	if !ifaceRe.MatchString(id) {
		return TunnelStatus{Message: "недопустимое имя интерфейса"}
	}
	out, err := exec.Command(tool, "show", id, "dump").Output()
	if err != nil {
		// Туннель выключен или утилита недоступна — состояние «вниз».
		return TunnelStatus{Message: "туннель выключен"}
	}
	return parseDump(out)
}

// parseDump разбирает вывод `wg show <id> dump`.
func parseDump(out []byte) TunnelStatus {
	status := TunnelStatus{}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	for i, line := range lines {
		fields := strings.Split(line, "\t")
		if i == 0 {
			// Интерфейс: private-key, public-key, listen-port, fwmark.
			if len(fields) >= 3 {
				status.PublicKey = noneToEmpty(fields[1])
				status.ListenPort, _ = strconv.Atoi(fields[2])
			}
			status.Up = true
			continue
		}
		// Пир: public-key, preshared-key, endpoint, allowed-ips,
		// latest-handshake, transfer-rx, transfer-tx, persistent-keepalive.
		if len(fields) < 8 {
			continue
		}
		peer := PeerStatus{
			PublicKey:  noneToEmpty(fields[0]),
			Endpoint:   noneToEmpty(fields[2]),
			AllowedIPs: noneToEmpty(fields[3]),
		}
		peer.LastHandshake, _ = strconv.ParseInt(fields[4], 10, 64)
		peer.Rx, _ = strconv.ParseUint(fields[5], 10, 64)
		peer.Tx, _ = strconv.ParseUint(fields[6], 10, 64)
		peer.Keepalive, _ = strconv.Atoi(fields[7])
		status.Peers = append(status.Peers, peer)
	}
	return status
}

func noneToEmpty(value string) string {
	if value == "(none)" {
		return ""
	}
	return value
}

// Up поднимает туннель и включает его запуск при загрузке.
// При отключённом IPv6 действия IPv6 в конфигурации пропускаются.
func Up(kind, id string) (string, error) {
	out, err := runQuick(kind, id, "up")
	if err != nil {
		return out, err
	}
	// Запуск при загрузке — best effort (юнит может отсутствовать).
	_ = exec.Command("systemctl", "enable", unitName(kind, id)).Run()
	return out, nil
}

// Down опускает туннель и отключает его запуск при загрузке.
func Down(kind, id string) (string, error) {
	out, err := runQuick(kind, id, "down")
	if err != nil {
		return out, err
	}
	_ = exec.Command("systemctl", "disable", unitName(kind, id)).Run()
	return out, nil
}

// ApplyLive применяет текущий конфигурационный файл к уже поднятому
// интерфейсу без его перезапуска (wg-quick strip + wg syncconf):
// редактирование пиров не рвёт соединения остальных клиентов.
func ApplyLive(kind, id string) error {
	quick, tool := Binaries(kind)
	if !ifaceRe.MatchString(id) {
		return fmt.Errorf("недопустимое имя интерфейса %q", id)
	}
	strip := exec.Command(quick, "strip", filepath.Join(Dir(kind), id+".conf"))
	out, err := strip.Output()
	if err != nil {
		return fmt.Errorf("wg-quick strip: %w", err)
	}
	tmp, err := os.CreateTemp("", "netmgr-wg-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(tmp.Name(), out, 0600); err != nil {
		return err
	}
	if out, err := exec.Command(tool, "syncconf", id, tmp.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("syncconf %s: %s", id, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnabledAtBoot сообщает, включён ли туннель при загрузке системы.
func EnabledAtBoot(kind, id string) bool {
	if !ifaceRe.MatchString(id) {
		return false
	}
	return exec.Command("systemctl", "is-enabled", unitName(kind, id)).Run() == nil
}
