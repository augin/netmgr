package server

import (
	"slices"
	"testing"

	"netmgr/internal/netif"
)

func TestVPNInterfaceNames(t *testing.T) {
	ifaces := []netif.Interface{
		{Name: "ens192"}, {Name: "ens224"},
		{Name: "wg0"}, {Name: "awg1"},
	}
	names := vpnInterfaceNames(ifaces)

	// Стандартные имена туннелей скрываются всегда.
	for _, want := range []string{"wg0", "awg1"} {
		if !slices.Contains(names, want) {
			t.Errorf("нет имени туннеля %q: %v", want, names)
		}
	}
	// Обычные интерфейсы не попадают в список.
	for _, keep := range []string{"ens192", "ens224"} {
		if slices.Contains(names, keep) {
			t.Errorf("физический интерфейс %q помечен как VPN: %v", keep, names)
		}
	}
	// Отсортирован для стабильного вывода.
	if !slices.IsSorted(names) {
		t.Errorf("список не отсортирован: %v", names)
	}
}
