package addons

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// UpdateInfo — результат проверки обновления компонента.
type UpdateInfo struct {
	Checked   bool   `json:"checked"`
	Available bool   `json:"available"`
	Current   string `json:"current,omitempty"`
	Candidate string `json:"candidate,omitempty"`
	Error     string `json:"error,omitempty"`
}

const (
	sourceModuleDir = "/usr/local/src/amneziawg-linux-kernel-module"
	sourceToolsDir  = "/usr/local/src/amneziawg-tools"
	moduleRepoURL   = "https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git"
	toolsRepoURL    = "https://github.com/amnezia-vpn/amneziawg-tools.git"
	updatesJobID    = "*"
)

func cmdEnv() []string {
	return append(os.Environ(),
		"DEBIAN_FRONTEND=noninteractive",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	)
}

// UpdateInfo возвращает последний результат проверки обновления компонента.
func (m *Manager) UpdateInfo(id string) UpdateInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updates == nil {
		return UpdateInfo{}
	}
	return m.updates[id]
}

// UpdatesCheckedAt возвращает время последней успешной проверки обновлений.
func (m *Manager) UpdatesCheckedAt() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.updatesAt
}

// markActionDone обновляет кэш проверки после успешной установки,
// обновления или удаления компонента.
func (m *Manager) markActionDone(job *Job) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updates == nil {
		m.updates = map[string]UpdateInfo{}
	}
	switch job.Action {
	case "install", "update":
		m.updates[job.AddonID] = UpdateInfo{Checked: true}
	case "remove":
		delete(m.updates, job.AddonID)
	}
}

// CheckUpdates запускает фоновую проверку обновлений всех компонентов:
// обновляет списки APT и сверяет версии пакетов (для AmneziaWG — теги
// исходников с GitHub).
func (m *Manager) CheckUpdates() (*Job, error) {
	m.mu.Lock()
	if m.job != nil && m.job.Running {
		m.mu.Unlock()
		return nil, fmt.Errorf("другая операция ещё выполняется: %s", m.job.AddonID)
	}
	m.counter++
	job := &Job{
		ID:        fmt.Sprintf("add-%d", m.counter),
		AddonID:   updatesJobID,
		Action:    "check",
		Running:   true,
		StartedAt: time.Now(),
	}
	m.job = job
	m.mu.Unlock()

	go m.runCheckUpdates(job)
	return job, nil
}

func (m *Manager) runCheckUpdates(job *Job) {
	defer func() {
		m.mu.Lock()
		job.Running = false
		job.FinishedAt = time.Now()
		m.mu.Unlock()
	}()

	job.write([]byte("Обновление списков пакетов (apt-get update)…\n"))
	cmd := exec.Command("apt-get", "-o", "APT::Sandbox::User=root", "-q", "update")
	cmd.Env = cmdEnv()
	cmd.Stdout = job
	cmd.Stderr = job
	if err := cmd.Run(); err != nil {
		job.mu.Lock()
		job.Error = fmt.Sprintf("apt-get update: %v", err)
		job.mu.Unlock()
		job.write([]byte("\nПроверка обновлений не выполнена: ошибка apt-get update\n"))
		return
	}

	results := map[string]UpdateInfo{}
	for _, a := range List() {
		job.write([]byte("Проверка: " + a.Name + "…\n"))
		upd := checkAddonUpdate(job, a)
		results[a.ID] = upd
		if upd.Error != "" {
			job.write([]byte("  ошибка: " + upd.Error + "\n"))
		} else if upd.Available {
			job.write([]byte("  доступно обновление: " + upd.Current + " → " + upd.Candidate + "\n"))
		}
	}

	m.mu.Lock()
	m.updates = results
	m.updatesAt = time.Now()
	m.mu.Unlock()
	job.write([]byte("\nПроверка обновлений завершена.\n"))
}

func checkAddonUpdate(job *Job, a Addon) UpdateInfo {
	st := Check(a)
	if !st.Installed {
		return UpdateInfo{Checked: true}
	}
	if a.Method == MethodSource {
		return checkSourceUpdate()
	}
	return checkAptUpdate(a)
}

func checkAptUpdate(a Addon) UpdateInfo {
	upd := UpdateInfo{Checked: true}
	var cur, cand []string
	for _, pkg := range a.Packages {
		inst, err := installedVersion(pkg)
		if err != nil || inst == "" {
			continue
		}
		latest, err := candidateVersion(pkg)
		if err != nil {
			upd.Error = err.Error()
			return upd
		}
		cur = append(cur, pkg+" "+inst)
		if latest == "" || latest == "(none)" {
			continue
		}
		cand = append(cand, pkg+" "+latest)
		less, err := versionLess(inst, latest)
		if err != nil {
			upd.Error = fmt.Sprintf("%s: сравнение версий: %v", pkg, err)
			return upd
		}
		if less {
			upd.Available = true
		}
	}
	upd.Current = strings.Join(cur, ", ")
	upd.Candidate = strings.Join(cand, ", ")
	return upd
}

func installedVersion(pkg string) (string, error) {
	out, err := exec.Command("dpkg-query", "-W", "-f=${Version}", pkg).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func candidateVersion(pkg string) (string, error) {
	out, err := exec.Command("apt-cache", "policy", pkg).Output()
	if err != nil {
		return "", fmt.Errorf("apt-cache policy %s: %w", pkg, err)
	}
	return parseAptCandidate(string(out)), nil
}

// parseAptCandidate вытаскивает поле Candidate из вывода apt-cache policy.
func parseAptCandidate(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Candidate:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Candidate:"))
		}
	}
	return ""
}

func versionLess(a, b string) (bool, error) {
	err := exec.Command("dpkg", "--compare-versions", a, "lt", b).Run()
	if err == nil {
		return true, nil
	}
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

func checkSourceUpdate() UpdateInfo {
	upd := UpdateInfo{Checked: true}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	latestModule, err := latestRemoteTag(ctx, moduleRepoURL)
	if err != nil {
		upd.Error = "GitHub (модуль AmneziaWG): " + err.Error()
		return upd
	}
	latestTools, err := latestRemoteTag(ctx, toolsRepoURL)
	if err != nil {
		upd.Error = "GitHub (утилиты AmneziaWG): " + err.Error()
		return upd
	}
	curModule := localGitTag(sourceModuleDir)
	curTools := localGitTag(sourceToolsDir)
	if curTools == "" {
		curTools = installedAwgVersion()
	}

	curParts := []string{"модуль " + orUnknown(curModule), "утилиты " + orUnknown(curTools)}
	upd.Current = strings.Join(curParts, ", ")
	upd.Candidate = "модуль " + latestModule + ", утилиты " + latestTools
	upd.Available = curModule != latestModule || curTools != latestTools
	return upd
}

func orUnknown(v string) string {
	if v == "" {
		return "неизвестно"
	}
	return v
}

func localGitTag(dir string) string {
	if _, err := os.Stat(dir); err != nil {
		return ""
	}
	out, err := exec.Command("git", "-C", dir, "describe", "--tags", "--exact-match", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func installedAwgVersion() string {
	out, err := exec.Command("awg", "--version").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if len(fields) >= 2 {
		return strings.TrimSpace(fields[1])
	}
	return ""
}

// latestRemoteTag — старший тег в git-репозитории по версии (sort -V).
func latestRemoteTag(ctx context.Context, repo string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--tags", "--refs", repo)
	cmd.Env = cmdEnv()
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return "", fmt.Errorf("%s", strings.TrimSpace(string(ee.Stderr)))
		}
		return "", err
	}
	tags := parseRemoteTags(string(out))
	if len(tags) == 0 {
		return "", fmt.Errorf("теги не найдены")
	}
	sort.Slice(tags, func(i, j int) bool { return tagLess(tags[i], tags[j]) })
	return tags[len(tags)-1], nil
}

// parseRemoteTags разбирает вывод `git ls-remote --tags --refs`.
func parseRemoteTags(out string) []string {
	tags := []string{}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		tag := strings.TrimPrefix(parts[1], "refs/tags/")
		if tag != "" && !strings.HasSuffix(tag, "^{}") {
			tags = append(tags, tag)
		}
	}
	return tags
}

// tagLess сравнивает теги в духе sort -V: числовые части как числа,
// суффикс после версии (например, -02) считается новее.
func tagLess(a, b string) bool {
	as, bs := versionTokens(a), versionTokens(b)
	n := len(as)
	if len(bs) < n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		x, y := as[i], bs[i]
		xn, xerr := strconv.ParseUint(x, 10, 64)
		yn, yerr := strconv.ParseUint(y, 10, 64)
		if xerr == nil && yerr == nil {
			if xn != yn {
				return xn < yn
			}
			continue
		}
		// числовая часть старше/новее в зависимости от позиции
		if xerr == nil && yerr != nil {
			return true
		}
		if xerr != nil && yerr == nil {
			return false
		}
		if x != y {
			return x < y
		}
	}
	return len(as) < len(bs)
}

func versionTokens(v string) []string {
	var out []string
	start := 0
	isDigit := v[0] >= '0' && v[0] <= '9'
	for i := 1; i < len(v); i++ {
		d := v[i] >= '0' && v[i] <= '9'
		if d != isDigit {
			out = append(out, v[start:i])
			start = i
			isDigit = d
		}
	}
	if start < len(v) {
		out = append(out, v[start:])
	}
	return out
}
