// Package catalog — каталог сервисов для маршрутизации по доменам.
//
// Данные (сервисы, правила и иконки) взяты из каталога пресетов
// AWG Manager и встроены в netmgr: внешних загрузок нет, списки правил
// (rule-set и текстовые) берутся по URL самим демоном firc и обновляются
// им автоматически. Обновление каталога — scripts/gen-catalog.mjs.
package catalog

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

//go:embed catalog.json
var raw []byte

// Preset — сервис каталога (например, «Netflix» или «Все AI сервисы»).
type Preset struct {
	// ID — идентификатор пресета в каталоге.
	ID string `json:"id"`
	// Name — название, оно же становится названием группы firc.
	Name string `json:"name"`
	// Category — категория: social, media, ai, developer, cloud, gaming, block.
	Category string `json:"category"`
	// Icon — иконка сервиса, как в каталоге AWG Manager.
	Icon *Icon `json:"icon,omitempty"`
	// Notice — примечание к пресету (показывается со знаком ⚠).
	Notice string `json:"notice,omitempty"`
	// Sensitive — пресет про контент 18+.
	Sensitive bool `json:"sensitive,omitempty"`
	// Covers — идентификаторы сервисов, которые входят в этот составной пресет.
	Covers []string `json:"covers,omitempty"`
	// Domains — домены сервиса (правила firc типа namespace).
	Domains []string `json:"domains,omitempty"`
	// Subnets — подсети сервиса (правила firc типа subnet/subnet6).
	Subnets []string `json:"subnets,omitempty"`
	// Lists — URL списков правил: текстовых и rule-set (sing-box, .srs).
	Lists []string `json:"lists,omitempty"`
	// Action — как обрабатывать трафик: tunnel (через интерфейс группы)
	// или reject (блокировка).
	Action string `json:"action,omitempty"`
}

// Rule — правило маршрутизации firc.
type Rule struct {
	Type string `json:"type"`
	Rule string `json:"rule"`
}

// Icon — иконка сервиса для плитки 40×40: фон, рисунок SVG без обёртки
// <svg> и его масштаб внутри плитки (0.56 — половина и больше).
type Icon struct {
	// Bg — цвет фона плитки, например #191919.
	Bg string `json:"bg"`
	// SVG — рисунок: содержимое <svg>, без тега-обёртки.
	SVG string `json:"svg"`
	// ViewBox — система координат рисунка.
	ViewBox string `json:"viewBox"`
	// Scale — доля плитки, которую занимает рисунок.
	Scale float64 `json:"scale"`
}

var (
	once  sync.Once
	items []Preset
	fault error
)

// All — весь каталог пресетов.
func All() ([]Preset, error) {
	once.Do(func() { fault = json.Unmarshal(raw, &items) })
	if fault != nil {
		return nil, fault
	}
	return items, nil
}

// Find — пресет по идентификатору.
func Find(id string) (Preset, bool) {
	all, err := All()
	if err != nil {
		return Preset{}, false
	}
	for _, p := range all {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// Blocks — пресет блокирует трафик (реклама, трекеры): его группа
// направляется в служебный интерфейс firc «block», туннель не нужен.
func (p Preset) Blocks() bool {
	return p.Action == "reject"
}

// Rules — правила firc для пресета: домены — как namespace (домен
// и поддомены), подсети — как subnet или subnet6. Домен, который уже
// покрыт другим доменом пресета, не дублируется.
func (p Preset) Rules() []Rule {
	rules := make([]Rule, 0, len(p.Domains)+len(p.Subnets))
	for i, d := range p.Domains {
		d = normDomain(d)
		if d == "" || covered(p.Domains, i, d) {
			continue
		}
		rules = append(rules, Rule{Type: "namespace", Rule: d})
	}
	for _, s := range p.Subnets {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		typ := "subnet"
		if strings.Contains(s, ":") {
			typ = "subnet6"
		}
		rules = append(rules, Rule{Type: typ, Rule: s})
	}
	return rules
}

// normDomain приводит домен к нижнему регистру без точки на конце.
func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// covered — домен d уже покрыт другим доменом пресета (он его поддомен).
func covered(domains []string, self int, d string) bool {
	for j, other := range domains {
		if j == self {
			continue
		}
		other = normDomain(other)
		if other != "" && strings.HasSuffix(d, "."+other) {
			return true
		}
	}
	return false
}

// Validate проверяет, что данные каталога пригодны для работы: без неё
// ошибки формата всплывали бы только при открытии страницы.
func Validate() error {
	all, err := All()
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errors.New("каталог пресетов пуст")
	}
	seen := map[string]bool{}
	for _, p := range all {
		if p.ID == "" || p.Name == "" || p.Category == "" {
			return errors.New("в каталоге есть пресет без id, названия или категории")
		}
		if seen[p.ID] {
			return errors.New("в каталоге повторяется пресет " + p.ID)
		}
		seen[p.ID] = true
	}
	return nil
}
