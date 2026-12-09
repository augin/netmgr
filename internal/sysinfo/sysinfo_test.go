package sysinfo

import "testing"

func TestProcReads(t *testing.T) {
	up, err := Uptime()
	if err != nil || up <= 0 {
		t.Errorf("Uptime() = (%v, %v)", up, err)
	}

	l1, l5, l15, err := Load()
	if err != nil || l1 < 0 || l5 < 0 || l15 < 0 {
		t.Errorf("Load() = (%v, %v, %v, %v)", l1, l5, l15, err)
	}

	total, available, err := Memory()
	if err != nil || total == 0 {
		t.Errorf("Memory() = (%d, %d, %v)", total, available, err)
	}
	if available > total {
		t.Errorf("доступно памяти (%d) больше объёма (%d)", available, total)
	}

	pretty, kernel := OS()
	if pretty == "" || kernel == "" {
		t.Errorf("OS() = (%q, %q)", pretty, kernel)
	}
}
