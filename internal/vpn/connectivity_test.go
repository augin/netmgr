package vpn

import "testing"

func TestCheckConnectivityNotRunning(t *testing.T) {
	// Несуществующий интерфейс — туннель не запущен.
	res := CheckConnectivity(t.Context(), "e2e-no-if")
	if res.Connected || res.Reason != "tunnel_not_running" {
		t.Errorf("результат: %+v", res)
	}
}
