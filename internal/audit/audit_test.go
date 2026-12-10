package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLogAndTailNewestFirst(t *testing.T) {
	l := New(filepath.Join(t.TempDir(), "sub", "audit.log"))
	l.Log("admin", "10.0.0.1", "first", "а")
	l.Log("admin", "10.0.0.1", "second", "б")

	lines, err := l.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("строк: %d, ожидалось 2", len(lines))
	}
	if !strings.Contains(lines[0], "action=second") || !strings.Contains(lines[1], "action=first") {
		t.Errorf("порядок не от новых к старым: %v", lines)
	}
}

// Перевод строки в деталях не должен разрывать запись журнала.
func TestLogSanitizesNewlines(t *testing.T) {
	l := New(filepath.Join(t.TempDir(), "audit.log"))
	l.Log("u", "ip", "act", "строка1\nstrokа2\rконец")
	lines, _ := l.Tail(10)
	if len(lines) != 1 {
		t.Fatalf("запись разорвана на %d строк: %q", len(lines), lines)
	}
}

func TestNilLoggerIsSafe(t *testing.T) {
	var l *Logger
	l.Log("u", "ip", "act", "d")
	if lines, err := l.Tail(5); err != nil || lines != nil {
		t.Errorf("nil-журнал: %v %v", lines, err)
	}
}

func TestTailMissingFile(t *testing.T) {
	l := New(filepath.Join(t.TempDir(), "none.log"))
	if lines, err := l.Tail(5); err != nil || len(lines) != 0 {
		t.Errorf("отсутствующий файл: %v %v", lines, err)
	}
}
