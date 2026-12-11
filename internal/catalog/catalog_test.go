package catalog

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestValidateAndFind(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 50 {
		t.Errorf("слишком мало пресетов: %d", len(all))
	}
	if p, ok := Find("anthropic"); !ok || p.Name == "" {
		t.Errorf("пресет anthropic не найден: %+v", p)
	}
	if _, ok := Find("нет-такого"); ok {
		t.Error("нашёлся несуществующий пресет")
	}
}

func TestKnownData(t *testing.T) {
	p, ok := Find("anthropic")
	if !ok {
		t.Fatal("пресет anthropic не найден")
	}
	found := false
	for _, r := range p.Rules() {
		if r.Type == "namespace" && r.Rule == "claude.ai" {
			found = true
		}
	}
	if !found {
		t.Errorf("нет правила claude.ai: %v", p.Rules())
	}
	if len(p.Lists) == 0 || !strings.HasSuffix(p.Lists[0], ".srs") {
		t.Errorf("нет списка rule-set: %v", p.Lists)
	}

	// Подсети пресета Cloudflare: IPv6 — subnet6.
	ips, ok := Find("cloudflare-ips")
	if !ok {
		t.Fatal("пресет cloudflare-ips не найден")
	}
	var v4, v6 int
	for _, r := range ips.Rules() {
		switch r.Type {
		case "subnet":
			v4++
		case "subnet6":
			v6++
		}
	}
	if v4 == 0 || v6 == 0 {
		t.Errorf("подсети разобраны неверно: v4=%d v6=%d", v4, v6)
	}

	// Реклама блокируется, туннель не нужен.
	if ads, _ := Find("ads"); !ads.Blocks() {
		t.Error("пресет рекламы должен блокировать трафик")
	}
	if p.Blocks() {
		t.Error("пресет anthropic не должен блокировать трафик")
	}
}

func TestRulesDropCoveredDomains(t *testing.T) {
	p := Preset{
		Domains: []string{"Example.COM.", "www.example.com", "mail.example.com", "other.net"},
		Subnets: []string{"203.0.113.0/24", "2001:db8::/32"},
	}
	rules := p.Rules()
	want := map[string]string{
		"example.com":    "namespace",
		"other.net":      "namespace",
		"203.0.113.0/24": "subnet",
		"2001:db8::/32":  "subnet6",
	}
	if len(rules) != len(want) {
		t.Fatalf("правила: %v", rules)
	}
	for _, r := range rules {
		if want[r.Rule] != r.Type {
			t.Errorf("правило %s: тип %s, ожидался %s", r.Rule, r.Type, want[r.Rule])
		}
	}
}

func TestCoversPointAtKnownPresets(t *testing.T) {
	all, _ := All()
	for _, p := range all {
		for _, id := range p.Covers {
			if _, ok := Find(id); !ok {
				t.Errorf("пресет %s ссылается на неизвестный %s", p.ID, id)
			}
		}
	}
}

func TestIconsAreRenderable(t *testing.T) {
	all, _ := All()
	for _, p := range all {
		if p.Icon == nil {
			t.Errorf("у пресета %s нет иконки", p.ID)
			continue
		}
		if !strings.HasPrefix(p.Icon.Bg, "#") {
			t.Errorf("пресет %s: фон %q не цвет", p.ID, p.Icon.Bg)
		}
		if p.Icon.Scale <= 0 || p.Icon.Scale > 1 {
			t.Errorf("пресет %s: масштаб %v", p.ID, p.Icon.Scale)
		}
		// Рисунок — размеченный фрагмент SVG без обёртки и скриптов.
		if !strings.Contains(p.Icon.SVG, "<") || strings.Contains(p.Icon.SVG, "<svg") ||
			strings.Contains(p.Icon.SVG, "<script") {
			t.Errorf("пресет %s: рисунок выглядит неверно: %.60q", p.ID, p.Icon.SVG)
		}
		dec := xml.NewDecoder(strings.NewReader("<svg>" + p.Icon.SVG + "</svg>"))
		for {
			if _, err := dec.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Errorf("пресет %s: рисунок не разбирается как SVG: %v", p.ID, err)
				break
			}
		}
	}
}
