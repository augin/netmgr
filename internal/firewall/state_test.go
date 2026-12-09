package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveStateBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// Первое сохранение: файла ещё нет — копии не создаётся.
	st := State{Forwarding: true}
	if err := SaveState(path, &st); err != nil {
		t.Fatal(err)
	}

	// Второе сохранение: предыдущее состояние уходит в резервную копию.
	st.NATEnabled = true
	if err := SaveState(path, &st); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "backups", "state-*.json"))
	if len(matches) == 0 {
		t.Fatal("резервная копия не создана")
	}

	// Восстановление возвращает состояние до последнего изменения.
	if err := RestoreState(path, matches[len(matches)-1]); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var back State
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.NATEnabled {
		t.Error("восстановлено состояние после изменения, ожидалось до")
	}
	if !back.Forwarding {
		t.Error("восстановленное состояние потеряло данные")
	}
}
