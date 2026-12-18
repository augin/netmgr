package warp

import "testing"

func TestNormalizeAPConfig(t *testing.T) {
	cfg := normalizeAPConfig(APConfig{
		ProfileMode: "single",
		Profiles: []APProfile{
			{Name: "A", Enabled: true, TargetKind: "bad", CheckIntervalSec: 1,
				FailThreshold: 999, CooldownSec: 0,
				Filters: APFilters{Protocol: "x", ExcludeColos: []string{"dme", "DME"},
					AllowedCountries: []string{" de ", ""}, MaxRttMs: -5}},
			{Name: "B", Enabled: true, CheckIntervalSec: 60},
		},
	})
	if cfg.AutoRename == nil || !*cfg.AutoRename {
		t.Error("auto_rename должен быть включён по умолчанию")
	}
	p := cfg.Profiles[0]
	if p.ID == "" || p.CheckIntervalSec != 15 || p.FailThreshold != 100 ||
		p.CooldownSec != 120 || p.TargetKind != "awg" || p.Filters.Protocol != "awg" {
		t.Errorf("нормализация профиля: %+v", p)
	}
	if len(p.Filters.ExcludeColos) != 1 || p.Filters.ExcludeColos[0] != "DME" ||
		len(p.Filters.AllowedCountries) != 1 || p.Filters.AllowedCountries[0] != "DE" {
		t.Errorf("нормализация фильтров: %+v", p.Filters)
	}
	// В режиме single активен только первый включённый.
	if !p.Enabled || cfg.Profiles[1].Enabled || cfg.ActiveProfileID != p.ID {
		t.Errorf("single-режим: %+v", cfg)
	}
	// Дубликат id заменяется на новый.
	dup := normalizeAPConfig(APConfig{Profiles: []APProfile{{ID: "x"}, {ID: "x"}}})
	if dup.Profiles[0].ID == dup.Profiles[1].ID {
		t.Errorf("дубликаты id не разведены: %+v", dup.Profiles)
	}
}

func TestEvaluateAP(t *testing.T) {
	f := APFilters{ExcludeColos: []string{"DME"}, AllowedCountries: []string{"DE"}, MaxRttMs: 300}
	if r, _ := evaluateAP(APTrace{}, errTest, f, false, true); r == "" {
		t.Error("ошибка связи не отмечена")
	}
	if r, bad := evaluateAP(APTrace{Colo: "dme", Loc: "DE", LatencyMs: 50}, nil, f, false, true); r == "" || !bad {
		t.Errorf("исключённый колокейшн: %q bad=%v", r, bad)
	}
	if r, bad := evaluateAP(APTrace{Colo: "FRA", Loc: "RU", LatencyMs: 50}, nil, f, false, true); r == "" || !bad {
		t.Errorf("страна не из разрешённых: %q bad=%v", r, bad)
	}
	if r, _ := evaluateAP(APTrace{Colo: "FRA", Loc: "DE", Warp: "off", LatencyMs: 50}, nil, f, false, true); r == "" {
		t.Error("трафик мимо WARP не отмечен")
	}
	if r, _ := evaluateAP(APTrace{Colo: "FRA", Loc: "DE", LatencyMs: 500}, nil, f, false, true); r == "" {
		t.Error("лимит задержки не сработал")
	}
	if r, _ := evaluateAP(APTrace{Colo: "FRA", Loc: "DE", LatencyMs: 50}, nil, APFilters{RequireTelegram: true}, true, false); r == "" {
		t.Error("недоступный Telegram не отмечен")
	}
	if r, bad := evaluateAP(APTrace{Colo: "FRA", Loc: "DE", Warp: "on", LatencyMs: 50}, nil, f, false, true); r != "" || bad {
		t.Errorf("валидная проверка отклонена: %q bad=%v", r, bad)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTest = testErr("нет связи")
