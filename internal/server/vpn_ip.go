package server

// IP-арифметика и разбор адресов VPN: подсети серверов, выбор свободного
// адреса клиента, идентификаторы клиентов в путях API.

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"

	"netmgr/internal/vpn"
)

// clientSeg — url-safe идентификатор публичного ключа клиента в пути API.
func clientSeg(pub string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(pub))
}

// segToClientPublic — обратное преобразование идентификатора клиента.
func segToClientPublic(seg string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil || len(raw) == 0 {
		return "", fmt.Errorf("некорректный идентификатор клиента")
	}
	return string(raw), nil
}

// firstIP — первый адрес из списка AllowedIPs ("10.0.0.2/32, …" → "10.0.0.2").
func firstIP(allowed string) string {
	for _, part := range strings.Split(allowed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "/"); idx >= 0 {
			return part[:idx]
		}
		return part
	}
	return ""
}

// shortKey — короткое обозначение публичного ключа для списка.
func shortKey(pub string) string {
	if len(pub) > 8 {
		return pub[:8] + "…"
	}
	return pub
}

// parseServerNet — первый IPv4-адрес и подсеть сервера из конфигурации.
func parseServerNet(address string) (net.IP, *net.IPNet, error) {
	for _, part := range strings.Split(address, ",") {
		part = strings.TrimSpace(part)
		ip, ipnet, err := net.ParseCIDR(part)
		if err != nil || ip.To4() == nil {
			continue
		}
		return ip.To4(), ipnet, nil
	}
	return nil, nil, fmt.Errorf("в конфигурации нет адреса IPv4")
}

// v4Subnet — подсеть IPv4 конфигурации: "172.16.6.1/24" → "172.16.6.0/24".
func v4Subnet(address string) string {
	_, ipnet, err := parseServerNet(address)
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// serverUsedIPs — занятые адреса подсети сервера (сервер и клиенты).
func serverUsedIPs(t *vpn.Tunnel) map[string]bool {
	used := map[string]bool{}
	if ip, _, err := parseServerNet(t.Address); err == nil {
		used[ip.String()] = true
	}
	for _, p := range t.Peers {
		if ip := firstIP(p.AllowedIPs); ip != "" {
			used[ip] = true
		}
	}
	return used
}

// nextClientIP выбирает первый свободный адрес в подсети сервера
// (без сетевого и широковещательного). extraUsed — доп. занятые адреса
// (например, у клиентов в парковке).
func nextClientIP(t *vpn.Tunnel, extraUsed map[string]bool) (string, error) {
	_, ipnet, err := parseServerNet(t.Address)
	if err != nil {
		return "", err
	}
	ones, bits := ipnet.Mask.Size()
	total := 1 << uint(bits-ones)
	if total < 4 {
		return "", fmt.Errorf("подсеть сервера слишком мала")
	}
	used := serverUsedIPs(t)
	for ip := range extraUsed {
		used[ip] = true
	}
	cur := append(net.IP(nil), ipnet.IP.To4()...)
	for i := 1; i < total-1; i++ {
		incIP(cur)
		if !used[cur.String()] {
			return cur.String(), nil
		}
	}
	return "", fmt.Errorf("в подсети нет свободных адресов")
}

// incIP увеличивает IPv4-адрес на 1.
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			return
		}
	}
}

// parkedIPs — адреса клиентов в парковке (выключенные).
func (s *Server) parkedIPs(kind, id string) map[string]bool {
	out := map[string]bool{}
	for _, mc := range s.vpnServerMeta(kind, id).Clients {
		if mc.Disabled && mc.Peer != nil {
			if ip := firstIP(mc.Peer.AllowedIPs); ip != "" {
				out[ip] = true
			}
		}
	}
	return out
}
