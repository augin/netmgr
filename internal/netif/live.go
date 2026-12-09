package netif

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// LiveLink — строка `ip -json link show`.
type LiveLink struct {
	Ifindex   int      `json:"ifindex"`
	Ifname    string   `json:"ifname"`
	Flags     []string `json:"flags"`
	MTU       int      `json:"mtu"`
	OperState string   `json:"operstate"`
	MAC       string   `json:"address"`
	AltNames  []string `json:"altnames"`
}

// AddrInfo — один адрес интерфейса.
type AddrInfo struct {
	Family    string `json:"family"`
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
	Scope     string `json:"scope"`
	Label     string `json:"label"`
}

// LiveAddr — строка `ip -json addr show`.
type LiveAddr struct {
	Ifname   string     `json:"ifname"`
	AddrInfo []AddrInfo `json:"addr_info"`
}

// Route — строка `ip -json route show`.
type Route struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
	Scope    string `json:"scope"`
	PrefSrc  string `json:"prefsrc"`
	Metric   int    `json:"metric"`
	Priority int    `json:"priority"`
}

// Interface — объединённое состояние интерфейса.
type Interface struct {
	Name       string       `json:"name"`
	Index      int          `json:"index"`
	State      string       `json:"state"`
	Up         bool         `json:"up"`
	MAC        string       `json:"mac"`
	MTU        int          `json:"mtu"`
	AltNames   []string     `json:"alt_names"`
	Addresses  []string     `json:"addresses"`
	Configured bool         `json:"configured"`
	Label      string       `json:"label,omitempty"` // человекочитаемое название (WAN, LAN…)
	Config     *IfaceConfig `json:"config,omitempty"`
}

// Live собирает текущее состояние сети через iproute2.
type Live struct {
	IPBinary string
}

// Interfaces возвращает список интерфейсов с живым состоянием и конфигурацией.
func (l *Live) Interfaces(cfg *File) ([]Interface, error) {
	var links []LiveLink
	if err := l.runJSON(&links, "link", "show"); err != nil {
		return nil, err
	}
	var addrs []LiveAddr
	if err := l.runJSON(&addrs, "addr", "show"); err != nil {
		return nil, err
	}
	addrByName := make(map[string][]string)
	for _, a := range addrs {
		for _, info := range a.AddrInfo {
			if info.Scope == "host" && info.Family == "inet6" && strings.HasPrefix(info.Local, "fe80:") {
				continue
			}
			addrByName[a.Ifname] = append(addrByName[a.Ifname], fmt.Sprintf("%s/%d", info.Local, info.Prefixlen))
		}
	}

	out := make([]Interface, 0, len(links))
	for _, lk := range links {
		iface := Interface{
			Name:      lk.Ifname,
			Index:     lk.Ifindex,
			State:     lk.OperState,
			Up:        hasFlag(lk.Flags, "UP"),
			MAC:       lk.MAC,
			MTU:       lk.MTU,
			AltNames:  lk.AltNames,
			Addresses: addrByName[lk.Ifname],
		}
		if cfg != nil {
			if s := cfg.Get(lk.Ifname, "inet"); s != nil {
				c := ToConfig(s)
				iface.Config = &c
				iface.Configured = true
			} else if s6 := cfg.Get(lk.Ifname, "inet6"); s6 != nil {
				c := ToConfig(s6)
				iface.Config = &c
				iface.Configured = true
			}
		}
		out = append(out, iface)
	}
	return out, nil
}

// Routes возвращает маршруты IPv4 и IPv6.
func (l *Live) Routes() ([]Route, error) {
	var v4, v6 []Route
	if err := l.runJSON(&v4, "route", "show"); err != nil {
		return nil, err
	}
	if err := l.runJSON(&v6, "-6", "route", "show"); err != nil {
		return nil, err
	}
	return append(v4, v6...), nil
}

func (l *Live) runJSON(out any, args ...string) error {
	bin := l.IPBinary
	if bin == "" {
		bin = "ip"
	}
	full := append([]string{"-json"}, args...)
	cmd := exec.Command(bin, full...)
	data, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
		}
		return fmt.Errorf("запуск ip %s: %w", strings.Join(args, " "), err)
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("разбор вывода ip %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}
