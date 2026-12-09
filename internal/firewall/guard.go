package firewall

import (
	"fmt"
	"sync"
	"time"
)

// Job — применённая конфигурация файрвола с отложенным автоскатом.
type Job struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"` // pending | confirmed | reverted
	Output    string    `json:"output,omitempty"`
	prev      *State    // состояние до применения
	timer     *time.Timer
}

// Guard применяет изменения файрвола с защитой от блокировки доступа:
// если администратор не подтвердит работу правила, прежнее состояние
// восстанавливается автоматически. Это спасает от ситуации, когда правило
// закрывает доступ к самой панели или к серверу по SSH.
type Guard struct {
	// RevertSeconds — задержка автоската.
	RevertSeconds int
	// Apply применяет состояние к системе (nftables + сохранение на диск).
	Apply func(st *State) (string, error)
	// OnChange — колбэк для журнала аудита.
	OnChange func(action, detail string)

	mu   sync.Mutex
	jobs map[string]*Job
}

// Arm применяет новое состояние (вызывается снаружи до вызова Arm)
// и планирует возврат к состоянию prev, если работа не подтверждена.
// Серия изменений продлевает уже ожидающую задачу: откат (если его не
// подтвердить) вернёт систему к состоянию до начала серии правок.
func (g *Guard) Arm(name string, prev *State) *Job {
	if g.RevertSeconds <= 0 {
		g.RevertSeconds = 90
	}
	delay := time.Duration(g.RevertSeconds) * time.Second

	g.mu.Lock()
	if g.jobs == nil {
		g.jobs = make(map[string]*Job)
	}
	// Уже есть ожидающее подтверждения изменение — продлеваем его таймер,
	// сохраняя исходный снимок состояния (до первой правки серии).
	for _, j := range g.jobs {
		if j.Status == "pending" {
			j.ExpiresAt = time.Now().Add(delay)
			if j.timer != nil {
				j.timer.Stop()
			}
			id := j.ID
			j.timer = time.AfterFunc(delay, func() { g.autoRevert(id) })
			jobCopy := *j
			g.mu.Unlock()
			if g.OnChange != nil {
				g.OnChange("firewall.apply",
					fmt.Sprintf("%s (продление автоската через %d с)", name, g.RevertSeconds))
			}
			return &jobCopy
		}
	}

	snapshot := *prev
	job := &Job{
		ID:        fmt.Sprintf("fw-%d", time.Now().UnixNano()),
		Name:      name,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(delay),
		Status:    "pending",
		prev:      &snapshot,
	}
	g.jobs[job.ID] = job
	for id, j := range g.jobs {
		if j.Status != "pending" && time.Since(j.CreatedAt) > 24*time.Hour {
			delete(g.jobs, id)
		}
	}
	id := job.ID
	job.timer = time.AfterFunc(delay, func() { g.autoRevert(id) })
	jobCopy := *job
	g.mu.Unlock()

	if g.OnChange != nil {
		g.OnChange("firewall.apply",
			fmt.Sprintf("%s (автоскат через %d с)", name, g.RevertSeconds))
	}
	return &jobCopy
}

// Confirm отменяет автоскат: правила подтверждены.
func (g *Guard) Confirm(id string) (*Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	job, ok := g.jobs[id]
	if !ok {
		return nil, fmt.Errorf("задача %s не найдена", id)
	}
	if job.Status != "pending" {
		return nil, fmt.Errorf("задача %s уже завершена (%s)", id, job.Status)
	}
	job.Status = "confirmed"
	if g.OnChange != nil {
		g.OnChange("firewall.confirm", job.Name)
	}
	jobCopy := *job
	return &jobCopy, nil
}

// Revert немедленно возвращает прежнее состояние файрвола.
func (g *Guard) Revert(id string) (*Job, error) {
	g.mu.Lock()
	job, ok := g.jobs[id]
	if !ok {
		g.mu.Unlock()
		return nil, fmt.Errorf("задача %s не найдена", id)
	}
	if job.Status != "pending" {
		g.mu.Unlock()
		return nil, fmt.Errorf("задача %s уже завершена (%s)", id, job.Status)
	}
	job.Status = "reverted"
	prev := job.prev
	g.mu.Unlock()

	out, err := g.Apply(prev)
	if err != nil {
		return nil, fmt.Errorf("откат правил: %w (%s)", err, out)
	}

	g.mu.Lock()
	job.Output = out
	jobCopy := *job
	g.mu.Unlock()
	if g.OnChange != nil {
		g.OnChange("firewall.revert", job.Name)
	}
	return &jobCopy, nil
}

func (g *Guard) autoRevert(id string) {
	g.mu.Lock()
	job, ok := g.jobs[id]
	if !ok || job.Status != "pending" {
		g.mu.Unlock()
		return
	}
	job.Status = "reverted"
	prev := job.prev
	name := job.Name
	g.mu.Unlock()

	out, err := g.Apply(prev)
	detail := fmt.Sprintf("%s: автоскат по таймауту", name)
	if err != nil {
		detail = fmt.Sprintf("%s: автоскат не удался: %v (%s)", name, err, out)
	}
	if g.OnChange != nil {
		g.OnChange("firewall.autorevert", detail)
	}
}

// Get возвращает задачу по идентификатору.
func (g *Guard) Get(id string) (*Job, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	job, ok := g.jobs[id]
	if !ok {
		return nil, false
	}
	jobCopy := *job
	return &jobCopy, true
}

// Jobs возвращает список задач за последние сутки.
func (g *Guard) Jobs() []Job {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Job, 0, len(g.jobs))
	for _, j := range g.jobs {
		if time.Since(j.CreatedAt) <= 24*time.Hour {
			out = append(out, *j)
		}
	}
	return out
}
