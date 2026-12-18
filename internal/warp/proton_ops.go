package warp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"netmgr/internal/vpn"
)

// ProtonConnectRequest — параметры подключения Free (grace period не нужен).
type ProtonConnectRequest struct {
	Ifname           string `json:"ifname,omitempty"`
	AcceptThirdParty bool   `json:"accept_third_party"`
}

// protonAuthed выполняет fn с сессией; на 401 продлевает сессию у Proton,
// а если не вышло — берёт новую у стороннего сервиса (только Free).
func protonAuthed(ctx context.Context, ifname string, a *ProtonAccount, fn func() error) error {
	err := fn()
	if !isProtonAuthError(err) {
		return err
	}
	if a.Source != ProtonSourceFree {
		return err
	}
	if protonRefreshToken(ctx, ifname, &a.Secrets) != nil {
		sec, serr := protonFreeSession(ctx, ifname)
		if serr != nil {
			return fmt.Errorf("%v; новая сессия: %w", err, serr)
		}
		a.Secrets.UID, a.Secrets.AccessToken, a.Secrets.RefreshToken = sec.UID, sec.AccessToken, sec.RefreshToken
	}
	return fn()
}

// protonKeyInUse — туннель, использующий ключ Proton.
func protonKeyInUse(priv string) (kind, id, name string, ok bool) {
	if strings.TrimSpace(priv) == "" {
		return "", "", "", false
	}
	for _, e := range vpn.ListAll() {
		if e.Tunnel.PrivateKey == priv {
			return e.Kind, e.Tunnel.ID, e.Tunnel.Name, true
		}
	}
	return "", "", "", false
}

// protonKeyReplaceable — ключ cur можно заменить другим, только если на нём
// не работает туннель.
func protonKeyReplaceable(cur *ProtonAccount, newPub string) error {
	if cur == nil || cur.PublicKey == newPub {
		return nil
	}
	if _, _, name, ok := protonKeyInUse(cur.Secrets.PrivateKey); ok {
		if name == "" {
			name = "ProtonVPN"
		}
		return fmt.Errorf("ключ ProtonVPN использует туннель %q — сначала удалите туннель", name)
	}
	return nil
}

// ProtonConnect подключает ProtonVPN Free. Повторный вызов сохраняет ключ.
func ProtonConnect(ctx context.Context, req ProtonConnectRequest) (*ProtonAccount, error) {
	if !req.AcceptThirdParty {
		return nil, errors.New("нужно согласие на использование стороннего сервиса")
	}
	protonMu.Lock()
	defer protonMu.Unlock()
	cur, err := LoadProton()
	if err != nil {
		return nil, err
	}
	a := &ProtonAccount{Source: ProtonSourceFree}
	if cur != nil && cur.Source == ProtonSourceFree && cur.Secrets.Seed != "" {
		a = cur.clone()
	} else {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		a.Secrets.Seed = base64.StdEncoding.EncodeToString(seed)
		if cur != nil {
			a.ViaIface = cur.ViaIface
		}
	}
	seed, err := base64.StdEncoding.DecodeString(a.Secrets.Seed)
	if err != nil {
		return nil, errors.New("повреждён seed учётной записи Proton")
	}
	if a.Secrets.PrivateKey, a.PublicKey, _, err = protonKeys(seed); err != nil {
		return nil, err
	}
	if err := protonKeyReplaceable(cur, a.PublicKey); err != nil {
		return nil, err
	}
	sec, err := protonFreeSession(ctx, req.Ifname)
	if err != nil {
		return nil, err
	}
	a.Secrets.UID, a.Secrets.AccessToken, a.Secrets.RefreshToken = sec.UID, sec.AccessToken, sec.RefreshToken
	if err := protonRenew(ctx, req.Ifname, a, true); err != nil {
		return nil, err
	}
	return a, nil
}

// protonRenew перевыпускает сертификат и обновляет серверы Free.
func protonRenew(ctx context.Context, ifname string, a *ProtonAccount, force bool) error {
	now := time.Now()
	if force || a.CertRefresh.IsZero() || !now.Before(a.CertRefresh) {
		if err := protonAuthed(ctx, ifname, a, func() error {
			return protonRegisterCert(ctx, ifname, a, now)
		}); err != nil {
			return fmt.Errorf("сертификат ключа: %w", err)
		}
	}
	if force || a.ServersAt.IsZero() || now.Sub(a.ServersAt) >= protonServersTTL || len(a.Servers) == 0 {
		var list []ProtonServer
		if err := protonAuthed(ctx, ifname, a, func() (err error) {
			list, err = protonFetchServers(ctx, ifname, &a.Secrets)
			return err
		}); err != nil {
			return fmt.Errorf("список серверов: %w", err)
		}
		if len(list) == 0 {
			return errors.New("список серверов: бесплатных серверов в работе нет")
		}
		a.Servers, a.ServersAt = keepPing(list, a.Servers), now
	}
	return SaveProton(a)
}

// keepPing переносит измеренный пинг на обновлённый список.
func keepPing(fresh, old []ProtonServer) []ProtonServer {
	ping := map[string]int{}
	for _, s := range old {
		ping[s.Endpoint] = s.PingMs
	}
	for i := range fresh {
		fresh[i].PingMs = ping[fresh[i].Endpoint]
	}
	sortProtonServers(fresh)
	return fresh
}

// ProtonRefresh обновляет список серверов и сертификат Free.
func ProtonRefresh(ctx context.Context, ifname string) (*ProtonAccount, error) {
	protonMu.Lock()
	defer protonMu.Unlock()
	a, err := LoadProton()
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, ErrNoProtonAccount
	}
	if a.Source != ProtonSourceFree {
		return nil, errors.New("серверы своих конфигов задаются импортом")
	}
	if err := protonRenew(ctx, ifname, a, true); err != nil {
		return nil, err
	}
	return a, nil
}

// ProtonImport заменяет запись Proton своими конфигами.
func ProtonImport(ctx context.Context, confs []string) (*ProtonAccount, error) {
	if len(confs) == 0 || len(confs) > protonMaxConfs {
		return nil, fmt.Errorf("нужно от 1 до %d конфигов", protonMaxConfs)
	}
	a := &ProtonAccount{Source: ProtonSourceCustom, ServersAt: time.Now()}
	seen := map[string]bool{}
	for i, raw := range confs {
		priv, srv, err := parseProtonConf(raw)
		if err != nil {
			return nil, fmt.Errorf("конфиг %d: %w", i+1, err)
		}
		if i == 0 {
			a.Secrets.PrivateKey = priv
			if a.PublicKey, err = PublicKeyOf(priv); err != nil {
				return nil, fmt.Errorf("конфиг 1: %w", err)
			}
		}
		if !seen[srv.Endpoint] {
			seen[srv.Endpoint] = true
			a.Servers = append(a.Servers, srv)
		}
	}
	protonMu.Lock()
	defer protonMu.Unlock()
	cur, _ := LoadProton()
	if err := protonKeyReplaceable(cur, a.PublicKey); err != nil {
		return nil, err
	}
	if cur != nil {
		a.ViaIface = cur.ViaIface
		if cur.PublicKey == a.PublicKey {
			a.Servers = keepPing(a.Servers, cur.Servers)
		}
	}
	if err := SaveProton(a); err != nil {
		return nil, err
	}
	return a, nil
}

// ProtonMaintain продлевает сертификат и обновляет список серверов Free
// по срокам — вызывается из проверки автопилота. Ошибка не критична:
// туннель продолжает работать на прежних данных.
func ProtonMaintain(ctx context.Context, ifname string) error {
	a, err := LoadProton()
	if err != nil || a == nil || a.Source != ProtonSourceFree {
		return err
	}
	now := time.Now()
	if !a.CertRefresh.IsZero() && now.Before(a.CertRefresh) && now.Sub(a.ServersAt) < protonServersTTL && len(a.Servers) > 0 {
		return nil
	}
	if !protonMu.TryLock() {
		return nil
	}
	defer protonMu.Unlock()
	a, err = LoadProton()
	if err != nil || a == nil || a.Source != ProtonSourceFree {
		return err
	}
	if !a.CertRefresh.IsZero() && now.Before(a.CertRefresh) && now.Sub(a.ServersAt) < protonServersTTL && len(a.Servers) > 0 {
		return nil
	}
	return protonRenew(ctx, ifname, a, false)
}

// ProtonPing измеряет ICMP-задержку до серверов через маршрут ifname.
func ProtonPing(ctx context.Context, ifname string) (*ProtonAccount, error) {
	protonMu.Lock()
	defer protonMu.Unlock()
	a, err := LoadProton()
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, ErrNoProtonAccount
	}
	ips := make([]string, 0, len(a.Servers))
	for _, srv := range a.Servers {
		if ip := epIP(srv.Endpoint); ip != "" {
			ips = append(ips, ip)
		}
	}
	rtt, err := pingBatch(ctx, ifname, ips, 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	for i := range a.Servers {
		a.Servers[i].PingMs = rtt[epIP(a.Servers[i].Endpoint)]
	}
	sortProtonServers(a.Servers)
	if err := SaveProton(a); err != nil {
		return nil, err
	}
	return a, nil
}

// ProtonDelete удаляет запись Proton, если её ключ не занят туннелем.
func ProtonDelete() error {
	protonMu.Lock()
	defer protonMu.Unlock()
	cur, err := LoadProton()
	if err != nil {
		return err
	}
	if err := protonKeyReplaceable(cur, ""); err != nil {
		return err
	}
	return DeleteProton()
}

// ProtonServerByEndpoint возвращает сервер Proton по endpoint.
func ProtonServerByEndpoint(a *ProtonAccount, endpoint string) (ProtonServer, bool) {
	if a == nil {
		return ProtonServer{}, false
	}
	return a.server(NormalizeEndpoint(endpoint))
}

// ApplyProtonRoute направляет трафик к серверу Proton через туннель WARP
// (host-маршрут /32 dev warpN), как «Через туннель WARP» в awg-manager.
func ApplyProtonRoute(viaIface, endpoint string) error {
	viaIface = strings.TrimSpace(viaIface)
	if viaIface == "" {
		return nil
	}
	if _, err := net.InterfaceByName(viaIface); err != nil {
		return fmt.Errorf("интерфейс %s не найден", viaIface)
	}
	ip := epIP(endpoint)
	if ip == "" {
		return errors.New("endpoint должен быть IPv4-адресом с портом")
	}
	out, err := exec.Command("ip", "route", "replace", ip+"/32", "dev", viaIface).CombinedOutput()
	if err != nil {
		return fmt.Errorf("маршрут %s через %s: %v: %s", ip, viaIface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ClearProtonRoute убирает host-маршрут к старому серверу Proton.
func ClearProtonRoute(viaIface, endpoint string) {
	if strings.TrimSpace(viaIface) == "" {
		return
	}
	ip := epIP(endpoint)
	if ip == "" {
		return
	}
	_ = exec.Command("ip", "route", "del", ip+"/32", "dev", strings.TrimSpace(viaIface)).Run()
}

// ---------- ICMP-пинг через интерфейс ----------

// pingBatch отправляет ICMP echo до списка IPv4 через iface и возвращает
// лучшую задержку в мс для ответивших адресов.
func pingBatch(ctx context.Context, iface string, targets []string, timeout time.Duration) (map[string]int, error) {
	out := map[string]int{}
	seen := map[netip.Addr]bool{}
	var ips []netip.Addr
	for _, raw := range targets {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.Is4() || seen[addr] {
			continue
		}
		seen[addr] = true
		ips = append(ips, addr)
	}
	if len(ips) == 0 {
		return out, nil
	}
	if strings.TrimSpace(iface) != "" {
		if _, err := net.InterfaceByName(iface); err != nil {
			return nil, fmt.Errorf("интерфейс %s не найден", iface)
		}
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("ICMP-сокет: %w", err)
	}
	defer conn.Close()
	if strings.TrimSpace(iface) != "" {
		if sc, ok := conn.(interface {
			SyscallConn() (syscall.RawConn, error)
		}); ok {
			rc, err := sc.SyscallConn()
			if err != nil {
				return nil, err
			}
			var opErr error
			if err := rc.Control(func(fd uintptr) {
				opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}); err != nil {
				return nil, err
			}
			if opErr != nil {
				return nil, fmt.Errorf("привязка к %s: %w", iface, opErr)
			}
		}
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := int(idb[0])<<8 | int(idb[1])
	if id == 0 {
		id = 1
	}
	payload := []byte("netmgr-proton-ping")
	seqToIP := map[int]netip.Addr{}
	sentAt := map[int]time.Time{}
	send := func(seq int, ip netip.Addr) {
		msg := make([]byte, 8+len(payload))
		msg[0] = 8 // echo request
		msg[1] = 0
		msg[4] = byte(id >> 8)
		msg[5] = byte(id)
		msg[6] = byte(seq >> 8)
		msg[7] = byte(seq)
		copy(msg[8:], payload)
		ck := ipv4Checksum(msg)
		msg[2] = byte(ck >> 8)
		msg[3] = byte(ck)
		dst := &net.IPAddr{IP: net.IP(ip.AsSlice())}
		if _, err := conn.WriteTo(msg, dst); err == nil {
			seqToIP[seq] = ip
			sentAt[seq] = time.Now()
		}
	}
	// Два прохода echo, как в icmpprobe.awg-manager.
	n := len(ips)
	for i, ip := range ips {
		send(i+1, ip)
		send(i+1+n, ip)
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	buf := make([]byte, 1500)
	for len(out) < n {
		if ctx.Err() != nil {
			break
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(remain))
		rn, from, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		p := buf[:rn]
		// На raw-сокете ip4:icmp Linux обычно отдаёт ICMP без IP-заголовка,
		// но на всякий случай пропускаем IPv4-заголовок.
		if len(p) >= 20 && p[0]>>4 == 4 {
			ihl := int(p[0]&0x0f) * 4
			if ihl < 20 || len(p) < ihl {
				continue
			}
			p = p[ihl:]
		}
		if len(p) < 8 || p[0] != 0 || p[1] != 0 {
			continue
		}
		rid := int(p[4])<<8 | int(p[5])
		seq := int(p[6])<<8 | int(p[7])
		if rid != id {
			continue
		}
		ip, ok := seqToIP[seq]
		if !ok {
			continue
		}
		if fa, ok := from.(*net.IPAddr); ok && fa.IP != nil {
			if fa4 := fa.IP.To4(); fa4 != nil {
				addr, _ := netip.ParseAddr(fa4.String())
				if addr != ip {
					continue
				}
			}
		}
		ms := int(time.Since(sentAt[seq]).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		key := ip.String()
		if prev, ok := out[key]; !ok || ms < prev {
			out[key] = ms
		}
	}
	return out, nil
}
