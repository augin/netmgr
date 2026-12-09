package netif

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Job — задача применения конфигурации с отложенным автоскатом.
type Job struct {
	ID         string    `json:"id"`
	Iface      string    `json:"iface"`
	BackupPath string    `json:"backup_path"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Status     string    `json:"status"` // pending | confirmed | reverted
	Output     string    `json:"output,omitempty"`
}

// Applier применяет изменения конфигурации интерфейсов.
// После применения запускается таймер автоската: если администратор не
// подтвердит работу, конфигурация возвращается как была. Это защищает от
// потери доступа к серверу при ошибочных настройках сети.
type Applier struct {
	InterfacesFile string
	BackupDir      string
	RevertSeconds  int
	IPBinary       string

	mu   sync.Mutex
	jobs map[string]*Job
	// OnChange — колбэк для журнала аудита.
	OnChange func(action, detail string)
}

// ApplyResult — результат применения.
type ApplyResult struct {
	Job       *Job   `json:"job"`
	RevertSec int    `json:"revert_seconds"`
	Reverted  bool   `json:"reverted"`
	Output    string `json:"output"`
}

// Backup сохраняет резервную копию содержимого файла конфигурации.
// Возвращает путь к копии (или пустую строку при ошибке).
func (a *Applier) Backup(orig []byte) string {
	path, err := a.backup(orig)
	if err != nil {
		return ""
	}
	return path
}

// Set применяет конфигурацию интерфейса и планирует автоскат.
func (a *Applier) Set(cfg IfaceConfig) (*ApplyResult, error) {
	DeriveMethod(&cfg)
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if a.RevertSeconds <= 0 {
		a.RevertSeconds = 90
	}

	a.mu.Lock()
	if a.jobs == nil {
		a.jobs = make(map[string]*Job)
	}
	a.mu.Unlock()

	orig, err := os.ReadFile(a.InterfacesFile)
	if err != nil {
		return nil, fmt.Errorf("чтение %s: %w", a.InterfacesFile, err)
	}
	parsed, err := Parse(orig)
	if err != nil {
		return nil, fmt.Errorf("разбор %s: %w", a.InterfacesFile, err)
	}
	if err := parsed.Set(cfg); err != nil {
		return nil, err
	}
	rendered := parsed.Render()

	// Проверяем, что результат снова разбирается без ошибок.
	if _, err := Parse(rendered); err != nil {
		return nil, fmt.Errorf("проверка конфигурации не пройдена: %w", err)
	}

	backupPath, err := a.backup(orig)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(a.InterfacesFile, rendered, 0644); err != nil {
		return nil, fmt.Errorf("запись %s: %w", a.InterfacesFile, err)
	}

	out, err := a.ifUpDown(cfg.Name)
	if err != nil {
		// Применение не удалось — сразу возвращаем прежнюю конфигурацию.
		_, restoreErr := a.restore(backupPath, cfg.Name)
		status := fmt.Sprintf("ошибка применения: %v; вывод: %s", err, out)
		if restoreErr != nil {
			status += fmt.Sprintf("; ошибка отката: %v", restoreErr)
		}
		if a.OnChange != nil {
			a.OnChange("interfaces.apply.failed", fmt.Sprintf("%s: %s", cfg.Name, status))
		}
		return &ApplyResult{Reverted: true, Output: status}, fmt.Errorf("ifup %s: %w", cfg.Name, err)
	}

	job := &Job{
		ID:         newJobID(),
		Iface:      cfg.Name,
		BackupPath: backupPath,
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(time.Duration(a.RevertSeconds) * time.Second),
		Status:     "pending",
		Output:     out,
	}
	a.mu.Lock()
	a.jobs[job.ID] = job
	// Не копим задачи: удаляем завершённые старше суток.
	for id, j := range a.jobs {
		if j.Status != "pending" && time.Since(j.CreatedAt) > 24*time.Hour {
			delete(a.jobs, id)
		}
	}
	a.mu.Unlock()

	jobCopy := *job
	timer := time.AfterFunc(time.Duration(a.RevertSeconds)*time.Second, func() {
		a.autoRevert(job.ID)
	})
	_ = timer

	if a.OnChange != nil {
		a.OnChange("interfaces.apply", fmt.Sprintf("%s: %s (автоскат через %d с)",
			cfg.Name, oneLine(out), a.RevertSeconds))
	}
	return &ApplyResult{
		Job:       &jobCopy,
		RevertSec: a.RevertSeconds,
		Output:    out,
	}, nil
}

// Confirm отменяет автоскат: настройки подтверждены администратором.
func (a *Applier) Confirm(id string) (*Job, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	job, ok := a.jobs[id]
	if !ok {
		return nil, fmt.Errorf("задача %s не найдена", id)
	}
	if job.Status != "pending" {
		return nil, fmt.Errorf("задача %s уже завершена (%s)", id, job.Status)
	}
	job.Status = "confirmed"
	if a.OnChange != nil {
		a.OnChange("interfaces.confirm", job.Iface)
	}
	jobCopy := *job
	return &jobCopy, nil
}

// Revert возвращает конфигурацию из резервной копии немедленно.
func (a *Applier) Revert(id string) (*Job, error) {
	a.mu.Lock()
	job, ok := a.jobs[id]
	if !ok {
		a.mu.Unlock()
		return nil, fmt.Errorf("задача %s не найдена", id)
	}
	if job.Status != "pending" {
		a.mu.Unlock()
		return nil, fmt.Errorf("задача %s уже завершена (%s)", id, job.Status)
	}
	job.Status = "reverted"
	backupPath, iface := job.BackupPath, job.Iface
	a.mu.Unlock()

	out, err := a.restore(backupPath, iface)
	if err != nil {
		return nil, fmt.Errorf("откат %s: %w (%s)", iface, err, out)
	}
	a.mu.Lock()
	job.Output = oneLine(out)
	jobCopy := *job
	a.mu.Unlock()
	if a.OnChange != nil {
		a.OnChange("interfaces.revert", iface)
	}
	return &jobCopy, nil
}

// Get возвращает задачу по идентификатору.
func (a *Applier) Get(id string) (*Job, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	job, ok := a.jobs[id]
	if !ok {
		return nil, false
	}
	jobCopy := *job
	return &jobCopy, true
}

// Jobs возвращает список задач за последние сутки.
func (a *Applier) Jobs() []Job {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Job, 0, len(a.jobs))
	for _, j := range a.jobs {
		if time.Since(j.CreatedAt) <= 24*time.Hour {
			out = append(out, *j)
		}
	}
	return out
}

// ApplyAll приводит интерфейсы в соответствие конфигурации (ifup/ifdown по одному).
func (a *Applier) ApplyAll(names []string) (string, error) {
	var b strings.Builder
	for _, name := range names {
		out, err := a.ifUpDown(name)
		fmt.Fprintf(&b, "%s: %s\n", name, oneLine(out))
		if err != nil {
			return b.String(), fmt.Errorf("ifup %s: %w", name, err)
		}
	}
	return b.String(), nil
}

func (a *Applier) autoRevert(id string) {
	a.mu.Lock()
	job, ok := a.jobs[id]
	if !ok || job.Status != "pending" {
		a.mu.Unlock()
		return
	}
	job.Status = "reverted"
	backupPath, iface := job.BackupPath, job.Iface
	a.mu.Unlock()

	out, err := a.restore(backupPath, iface)
	detail := fmt.Sprintf("%s: автоскат по таймауту", iface)
	if err != nil {
		detail = fmt.Sprintf("%s: автоскат не удался: %v (%s)", iface, err, out)
	}
	if a.OnChange != nil {
		a.OnChange("interfaces.autorevert", detail)
	}
}

func (a *Applier) backup(orig []byte) (string, error) {
	dir := a.BackupDir
	if dir == "" {
		dir = filepath.Dir(a.InterfacesFile)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("создание каталога резервных копий: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("interfaces.%s", time.Now().Format("20060102-150405")))
	if err := os.WriteFile(path, orig, 0600); err != nil {
		return "", fmt.Errorf("резервная копия: %w", err)
	}
	return path, nil
}

func (a *Applier) restore(backupPath, iface string) (string, error) {
	// Сначала опускаем интерфейс: пока текущий конфиг ещё описывает его,
	// ifdown очищает адреса в ядре.
	downOut, downErr := a.ifDown(iface)

	data, err := os.ReadFile(backupPath)
	if err != nil {
		return string(downOut), fmt.Errorf("чтение резервной копии: %w", err)
	}
	if err := os.WriteFile(a.InterfacesFile, data, 0644); err != nil {
		return string(downOut), fmt.Errorf("восстановление %s: %w", a.InterfacesFile, err)
	}

	// Поднимаем только если восстановленный конфигурационный файл описывает
	// интерфейс; иначе он остаётся в исходном (опущенном) состоянии.
	described, err := a.isDescribed(iface)
	if err != nil {
		return string(downOut), err
	}
	var upOut []byte
	var upErr error
	if described {
		upOut, upErr = a.ifUp(iface)
	}
	out := string(downOut) + string(upOut)
	if upErr != nil {
		return out, upErr
	}
	if downErr != nil && !described {
		// ifdown «unknown interface» при восстановлении файла без stanza — норма.
		return out, nil
	}
	return out, nil
}

// isDescribed проверяет, описывает ли конфигурационный файл интерфейс.
func (a *Applier) isDescribed(name string) (bool, error) {
	data, err := os.ReadFile(a.InterfacesFile)
	if err != nil {
		return false, err
	}
	parsed, err := Parse(data)
	if err != nil {
		return false, err
	}
	return parsed.Get(name, "inet") != nil || parsed.Get(name, "inet6") != nil, nil
}

// ifUpDown перезапускает интерфейс: ifdown --force + ifup.
func (a *Applier) ifUpDown(name string) (string, error) {
	var b strings.Builder
	downOut, downErr := a.ifDown(name)
	b.Write(downOut)
	// ifdown может завершиться ошибкой, если интерфейс не был поднят — это нормально.

	upOut, upErr := a.ifUp(name)
	b.Write(upOut)
	if upErr != nil {
		if downErr != nil {
			fmt.Fprintf(&b, "(ifdown тоже завершился ошибкой: %v)\n", downErr)
		}
		return b.String(), upErr
	}
	return b.String(), nil
}

// ifDown опускает интерфейс (ifdown --force).
func (a *Applier) ifDown(name string) ([]byte, error) {
	cmd := exec.Command(a.lookup("ifdown"), "--force", name)
	out, err := cmd.CombinedOutput()
	var b strings.Builder
	fmt.Fprintf(&b, "$ ifdown --force %s\n%s\n", name, strings.TrimSpace(string(out)))
	return []byte(b.String()), err
}

// ifUp поднимает интерфейс (ifup).
func (a *Applier) ifUp(name string) ([]byte, error) {
	cmd := exec.Command(a.lookup("ifup"), name)
	out, err := cmd.CombinedOutput()
	var b strings.Builder
	fmt.Fprintf(&b, "$ ifup %s\n%s\n", name, strings.TrimSpace(string(out)))
	return []byte(b.String()), err
}

// lookup находит утилиту ifup/ifdown в PATH и стандартных каталогах sbin.
func (a *Applier) lookup(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/sbin", "/usr/sbin", "/usr/local/sbin"} {
		if p := filepath.Join(dir, name); fileExists(p) {
			return p
		}
	}
	return name
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", "; ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// newJobID создаёт идентификатор задачи применения сетевых настроек.
func newJobID() string {
	return fmt.Sprintf("net-%d", time.Now().UnixNano())
}
