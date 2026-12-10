// Package audit: журнал действий администратора.
package audit

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// Logger пишет журнал действий в файл (append-only).
type Logger struct {
	mu   sync.Mutex
	path string
}

// New создаёт журнал по пути path.
func New(path string) *Logger {
	return &Logger{path: path}
}

// Log записывает событие. detail — произвольный текст без переводов строк.
func (l *Logger) Log(user, ip, action, detail string) {
	if l == nil || l.path == "" {
		return
	}
	detail = strings.ReplaceAll(strings.ReplaceAll(detail, "\n", " "), "\r", " ")
	line := fmt.Sprintf("%s\tuser=%s\tip=%s\taction=%s\tdetail=%s\n",
		time.Now().UTC().Format(time.RFC3339), user, ip, action, detail)

	l.mu.Lock()
	defer l.mu.Unlock()
	// Сбой записи не должен ломать действие, но и молча терять
	// событие нельзя: пишем в системный журнал службы.
	if err := os.MkdirAll(dirOf(l.path), 0755); err != nil {
		log.Printf("журнал аудита: %v", err)
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		log.Printf("журнал аудита: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		log.Printf("журнал аудита: запись: %v", err)
	}
}

// Tail возвращает последние n строк журнала (от новых к старым).
func (l *Logger) Tail(n int) ([]string, error) {
	if l == nil || l.path == "" {
		return nil, nil
	}
	if n <= 0 || n > 1000 {
		n = 200
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	ring := make([]string, 0, n)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		if len(ring) == n {
			ring = ring[1:]
		}
		ring = append(ring, sc.Text())
	}
	// Разворачиваем: новые события сверху.
	for i, j := 0, len(ring)-1; i < j; i, j = i+1, j-1 {
		ring[i], ring[j] = ring[j], ring[i]
	}
	return ring, sc.Err()
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i > 0 {
		return path[:i]
	}
	return "."
}
