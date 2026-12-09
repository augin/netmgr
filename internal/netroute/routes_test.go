package netroute

import (
	"strings"
	"testing"
)

func TestValidateRoute(t *testing.T) {
	base := Route{
		ID: "rt-1", Name: "Сервер 1С", Enabled: true,
		Destination: "10.10.0.0/16", Gateway: "10.1.0.1",
	}
	if err := base.Validate(); err != nil {
		t.Errorf("корректный маршрут отклонён: %v", err)
	}

	// Маршрут через интерфейс без шлюза.
	dev := base
	dev.Gateway = ""
	dev.Interface = "ens192"
	if err := dev.Validate(); err != nil {
		t.Errorf("маршрут через интерфейс отклонён: %v", err)
	}

	// default.
	def := base
	def.Destination = "default"
	def.Gateway = "93.95.101.129"
	if err := def.Validate(); err != nil {
		t.Errorf("маршрут default отклонён: %v", err)
	}

	bad := []func(*Route){
		func(r *Route) { r.Name = "" },
		func(r *Route) { r.Destination = "сеть" },
		func(r *Route) { r.Destination = "10.10.0.0/33" },
		func(r *Route) { r.Gateway = "не шлюз" },
		func(r *Route) {
			r.Destination = "2001:db8::/32"
			r.Gateway = "10.1.0.1"
		},
		func(r *Route) { r.Gateway = ""; r.Interface = "" },
		func(r *Route) { r.Interface = "плохое имя" },
		func(r *Route) { r.Metric = -1 },
	}
	for i, mutate := range bad {
		r := base
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("случай %d должен быть отклонён", i)
		}
	}
}

func TestRouteArgs(t *testing.T) {
	r := Route{Destination: "10.10.0.0/16", Gateway: "10.1.0.1", Interface: "ens192", Metric: 100}
	got := strings.Join(r.args("replace"), " ")
	want := "route replace 10.10.0.0/16 via 10.1.0.1 dev ens192 metric 100"
	if got != want {
		t.Errorf("args = %q, ожидалось %q", got, want)
	}

	empty := Route{Destination: "default"}
	if got := strings.Join(empty.args("replace"), " "); got != "route replace default" {
		t.Errorf("args = %q", got)
	}
}

func TestApplyDiff(t *testing.T) {
	// Проверяем только вычисление наборов: реальные команды ip не выполняем.
	a := Route{ID: "1", Destination: "10.0.0.0/8", Gateway: "10.1.0.1"}
	b := Route{ID: "2", Destination: "172.16.0.0/12", Interface: "ens192"}
	if a.Key() == b.Key() {
		t.Error("разные маршруты должны иметь разные ключи")
	}
	same := a
	if a.Key() != same.Key() {
		t.Error("одинаковые маршруты должны иметь одинаковые ключи")
	}
}
