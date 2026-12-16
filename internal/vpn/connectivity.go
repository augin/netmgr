package vpn

// Проверка связи через туннель — порт testing.CheckConnectivity из
// awg-manager: HTTP-запрос к cp.cloudflare.com/generate_204 сокетом,
// привязанным к интерфейсу туннеля (SO_BINDTODEVICE), и задержка в мс.
// Запрос идёт через туннель и заодно поднимает ленивое рукопожатие.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

const (
	checkTimeout       = 7 * time.Second
	checkConnectTimout = 3 * time.Second
	checkHost          = "cp.cloudflare.com"
	checkRequest       = "GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n" +
		"User-Agent: netmgr\r\nConnection: close\r\n\r\n"
	// fallbackCheckIP — известный рабочий адрес cp.cloudflare.com
	// (как trace_ip в c-core/warpscout): системный DNS иногда отдаёт
	// другие адреса, которые через WARP не отвечают.
	fallbackCheckIP = "104.16.132.229"
)

// ConnectivityResult — результат проверки связи.
type ConnectivityResult struct {
	Connected bool   `json:"connected"`
	LatencyMs int    `json:"latency_ms,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// bindDeviceControl привязывает сокет к интерфейсу (SO_BINDTODEVICE).
func bindDeviceControl(ifname string) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var opErr error
		if err := c.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET,
				syscall.SO_BINDTODEVICE, ifname)
		}); err != nil {
			return err
		}
		return opErr
	}
}

// checkCandidates — адреса для пробы: сначала системный DNS, затем
// известный рабочий 104.16.132.229.
func checkCandidates(ctx context.Context) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(ip string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, checkHost); err == nil {
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil {
				add(v4.String())
			}
		}
	}
	add(fallbackCheckIP)
	return out
}

// httpProbeOnce — одна HTTP-проба через интерфейс к адресу ip:80.
func httpProbeOnce(ctx context.Context, ifname, ip string) (int, error) {
	dialer := &net.Dialer{
		Timeout: checkConnectTimout,
		Control: bindDeviceControl(ifname),
	}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "80"))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline := time.Now().Add(checkTimeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte(checkRequest)); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return 0, err
	}
	line := string(buf[:n])
	// Первая строка ответа: «HTTP/1.x 204 …».
	code := 0
	if i := strings.IndexByte(line, ' '); i > 0 {
		rest := line[i+1:]
		if j := strings.IndexByte(rest, ' '); j > 0 {
			rest = rest[:j]
		}
		_, _ = fmt.Sscanf(strings.TrimSpace(rest), "%d", &code)
	}
	if code < 200 || code >= 400 {
		return 0, fmt.Errorf("unexpected_response: code=%d", code)
	}
	latency := int(time.Since(start).Milliseconds())
	if latency <= 0 {
		latency = 1
	}
	return latency, nil
}

// CheckConnectivity выполняет HTTP-пробу через интерфейс туннеля.
func CheckConnectivity(ctx context.Context, id string) ConnectivityResult {
	if _, err := net.InterfaceByName(id); err != nil {
		return ConnectivityResult{Connected: false, Reason: "tunnel_not_running"}
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var lastReason string
	for _, ip := range checkCandidates(ctx) {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancelAttempt := context.WithTimeout(ctx, 3*time.Second)
		latency, err := httpProbeOnce(attemptCtx, id, ip)
		cancelAttempt()
		if err == nil {
			return ConnectivityResult{Connected: true, LatencyMs: latency}
		}
		lastReason = err.Error()
	}
	if lastReason == "" {
		lastReason = "connection_failed"
	}
	return ConnectivityResult{Connected: false, Reason: lastReason}
}
