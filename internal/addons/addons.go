// Package addons: управление дополнительными компонентами (пакеты и
// утилиты, которых нет в базовой установке Debian).
package addons

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Способы установки.
const (
	MethodAPT    = "apt"    // пакет из репозиториев Debian
	MethodSource = "source" // сборка из исходников
)

// Addon — дополнительный компонент.
type Addon struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Method      string   `json:"method"`
	Packages    []string `json:"packages"`
	Binaries    []string `json:"binaries"`
	Critical    bool     `json:"critical"` // компонент нельзя удалять
	Note        string   `json:"note,omitempty"`
}

// Status — состояние компонента.
type Status struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Detail    string `json:"detail,omitempty"`
}

// Job — выполняющаяся установка или удаление.
type Job struct {
	ID         string    `json:"id"`
	AddonID    string    `json:"addon_id"`
	Action     string    `json:"action"` // install | remove
	Running    bool      `json:"running"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`

	mu     sync.Mutex
	output bytes.Buffer
}

// Output возвращает текущий вывод операции.
func (j *Job) Output() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.output.String()
}

func (j *Job) write(p []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// Ограничиваем буфер вывода (последние 256 КБ).
	if j.output.Len() > 256*1024 {
		j.output.Reset()
		j.output.WriteString("[...начало вывода пропущено...]\n")
	}
	j.output.Write(p)
}

// List возвращает список дополнительных компонентов.
func List() []Addon {
	return []Addon{
		{
			ID:          "nftables",
			Name:        "nftables",
			Description: "Файрвол и NAT: все правила межсетевого экрана, маскарад и проброс портов",
			Method:      MethodAPT,
			Packages:    []string{"nftables"},
			Binaries:    []string{"nft"},
			Critical:    true,
		},
		{
			ID:          "ifupdown",
			Name:        "ifupdown",
			Description: "Управление сетевыми интерфейсами через /etc/network/interfaces",
			Method:      MethodAPT,
			Packages:    []string{"ifupdown"},
			Binaries:    []string{"ifup", "ifdown"},
			Critical:    true,
		},
		{
			ID:          "iproute2",
			Name:        "iproute2",
			Description: "Утилиты ip: адреса, маршруты, состояние интерфейсов",
			Method:      MethodAPT,
			Packages:    []string{"iproute2"},
			Binaries:    []string{"ip"},
			Critical:    true,
		},
		{
			ID:          "wireguard",
			Name:        "WireGuard",
			Description: "Туннели WireGuard: утилиты wg и wg-quick (модуль ядра входит в состав Debian)",
			Method:      MethodAPT,
			Packages:    []string{"wireguard-tools"},
			Binaries:    []string{"wg", "wg-quick"},
		},
		{
			ID:          "amneziawg",
			Name:        "AmneziaWG (AWG)",
			Description: "Туннели с обфускацией: утилиты awg/awg-quick и модуль ядра (сборка из исходников, в репозиториях Debian отсутствует)",
			Method:      MethodSource,
			Binaries:    []string{"awg", "awg-quick"},
			Note:        "Установка скачивает исходники с GitHub и собирает модуль ядра через DKMS — может занять несколько минут и требует заголовков ядра.",
		},
		{
			ID:          "qrencode",
			Name:        "qrencode",
			Description: "QR-коды конфигураций WireGuard для мобильных клиентов",
			Method:      MethodAPT,
			Packages:    []string{"qrencode"},
			Binaries:    []string{"qrencode"},
		},
	}
}

// Find возвращает компонент по идентификатору.
func Find(id string) (Addon, bool) {
	for _, a := range List() {
		if a.ID == id {
			return a, true
		}
	}
	return Addon{}, false
}

// Check определяет состояние компонента.
func Check(a Addon) Status {
	st := Status{Installed: true}
	for _, bin := range a.Binaries {
		if _, err := exec.LookPath(bin); err != nil {
			st.Installed = false
			break
		}
	}
	if a.Method == MethodAPT {
		for _, pkg := range a.Packages {
			out, err := exec.Command("dpkg-query", "-W", "-f=${Version}", pkg).Output()
			if err != nil {
				st.Installed = false
				break
			}
			version := strings.TrimSpace(string(out))
			if st.Version != "" {
				st.Version += ", "
			}
			st.Version += pkg + " " + version
		}
	}
	if a.ID == "amneziawg" {
		st.Detail = amneziaDetail()
	}
	return st
}

// amneziaDetail описывает состояние модуля ядра AmneziaWG.
func amneziaDetail() string {
	if _, err := os.Stat("/sys/module/amneziawg"); err == nil {
		return "модуль ядра загружен"
	}
	if out, err := exec.Command("modinfo", "amneziawg").Output(); err == nil {
		if m := regexp.MustCompile(`^version:\s*(.+)$`).FindSubmatch(out); m != nil {
			return "модуль ядра установлен (версия " + strings.TrimSpace(string(m[1])) + ")"
		}
		return "модуль ядра установлен"
	}
	if _, err := exec.LookPath("awg"); err == nil {
		return "утилиты установлены, модуль ядра не найден"
	}
	return "устанавливается из исходников с GitHub"
}

// --- выполнение операций ---

// Manager выполняет установки, по одной операции за раз
// (операции apt не могут идти параллельно).
type Manager struct {
	mu      sync.Mutex
	job     *Job
	counter int
}

// Job возвращает текущую операцию (или nil).
func (m *Manager) Job() *Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.job
}

// Install запускает установку компонента в фоне.
func (m *Manager) Install(id string) (*Job, error) {
	return m.start(id, "install")
}

// Remove запускает удаление компонента в фоне.
func (m *Manager) Remove(id string) (*Job, error) {
	return m.start(id, "remove")
}

func (m *Manager) start(id, action string) (*Job, error) {
	addon, ok := Find(id)
	if !ok {
		return nil, fmt.Errorf("неизвестный компонент %q", id)
	}
	if action == "remove" && addon.Critical {
		return nil, fmt.Errorf("компонент %s необходим для работы панели и не удаляется", addon.Name)
	}

	m.mu.Lock()
	if m.job != nil && m.job.Running {
		m.mu.Unlock()
		return nil, fmt.Errorf("другая операция ещё выполняется: %s", m.job.AddonID)
	}
	m.counter++
	job := &Job{
		ID:        fmt.Sprintf("add-%d", m.counter),
		AddonID:   addon.ID,
		Action:    action,
		Running:   true,
		StartedAt: time.Now(),
	}
	m.job = job
	m.mu.Unlock()

	go m.run(job, addon)
	return job, nil
}

func (m *Manager) run(job *Job, addon Addon) {
	defer func() {
		m.mu.Lock()
		job.Running = false
		job.FinishedAt = time.Now()
		m.mu.Unlock()
	}()

	cmd := exec.Command("bash", "-c", script(addon, job.Action))
	cmd.Env = append(os.Environ(),
		"DEBIAN_FRONTEND=noninteractive",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	)
	cmd.Stdout = job
	cmd.Stderr = job

	if err := cmd.Run(); err != nil {
		job.mu.Lock()
		job.Error = fmt.Sprintf("%v", err)
		job.mu.Unlock()
		job.write([]byte("\nОперация завершилась с ошибкой: " + err.Error() + "\n"))
		return
	}
	job.write([]byte("\nГотово.\n"))
}

// Write — интерфейс io.Writer для перехвата вывода команды.
func (j *Job) Write(p []byte) (int, error) {
	j.write(p)
	return len(p), nil
}

// apt возвращает команду apt-get с отключённой песочницей _apt:
// в служебном окружении (systemd User=, контейнеры) сброс привилегий
// seteuid(_apt) может быть запрещён, и apt завершается ошибкой.
func apt(action string) string {
	return "apt-get -o APT::Sandbox::User=root " + action
}

// script формирует команду установки или удаления.
func script(addon Addon, action string) string {
	if addon.Method == MethodSource {
		if action == "remove" {
			return `set -x
rm -f /usr/local/bin/awg /usr/local/bin/awg-quick /usr/local/sbin/awg /usr/local/sbin/awg-quick 2>/dev/null
dkms remove amneziawg/1.0.0 --all 2>/dev/null || true
echo "AmneziaWG удалён (исходники в /usr/local/src сохранены)"`
		}
		return "set -x\nexport DEBIAN_FRONTEND=noninteractive\n" +
			apt("update") + "\n" +
			apt(`install -y --no-install-recommends git build-essential automake libtool pkg-config dkms "linux-headers-$(uname -r)"`) + `
rm -rf /usr/local/src/amneziawg-tools
git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git /usr/local/src/amneziawg-tools
cd /usr/local/src/amneziawg-tools
./autogen.sh
./configure
make -j"$(nproc)"
make install
rm -rf /usr/local/src/amneziawg-linux-kernel-module
git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git /usr/local/src/amneziawg-linux-kernel-module
cd /usr/local/src/amneziawg-linux-kernel-module
make dkms-install || make -C src dkms-install
echo "AmneziaWG установлен"`
	}

	pkgs := strings.Join(addon.Packages, " ")
	if action == "remove" {
		return "set -x\n" + apt("remove -y "+pkgs)
	}
	return "set -x\n" + apt("update") + "\n" + apt("install -y --no-install-recommends "+pkgs)
}

// BinaryPath возвращает путь к утилите (для отладки).
func BinaryPath(name string) string {
	path, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	abs, _ := filepath.Abs(path)
	return abs
}
