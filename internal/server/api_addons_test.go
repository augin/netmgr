package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestAddonsListAndUnknownUpdate(t *testing.T) {
	e := newTestEnv(t)
	status, out := e.do("GET", "/api/addons", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/addons: %d %v", status, out)
	}
	items, _ := out["addons"].([]any)
	if len(items) == 0 {
		t.Fatal("список дополнений пуст")
	}
	first, _ := items[0].(map[string]any)
	if _, ok := first["update"]; !ok {
		t.Errorf("в элементе дополнения нет поля update: %v", first)
	}
	status, out = e.do("POST", "/api/addons/nope/update", map[string]any{})
	if status != http.StatusBadRequest || !strings.Contains(out["error"].(string), "неизвестный компонент") {
		t.Errorf("обновление неизвестного дополнения: %d %v", status, out)
	}
}
