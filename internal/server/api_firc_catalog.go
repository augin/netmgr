package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"netmgr/internal/auth"
	"netmgr/internal/catalog"
	"netmgr/internal/firc"
)

// handleFircCatalog — каталог сервисов для маршрутизации по доменам.
// Данные встроены в netmgr, демон firc для них не нужен.
func (s *Server) handleFircCatalog(w http.ResponseWriter, r *http.Request) {
	all, err := catalog.All()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"catalog": all})
}

// handleFircCatalogAdd — создаёт группы firc из пресетов каталога.
// Каждый пресет становится своей группой: правила — из его доменов и
// подсетей, списки правил — по URL из каталога. Пресеты с блокировкой
// (реклама) идут в служебный интерфейс «block», остальные — в выбранный.
func (s *Server) handleFircCatalogAdd(w http.ResponseWriter, r *http.Request) {
	if s.fircUnavailable(w) {
		return
	}
	var body struct {
		IDs       []string `json:"ids"`
		Interface string   `json:"interface"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Пресеты собираются заранее: ни одна группа не создаётся, если хоть
	// один сервис не найден или не выбран интерфейс назначения.
	presets := make([]catalog.Preset, 0, len(body.IDs))
	seen := map[string]bool{}
	for _, id := range body.IDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		p, ok := catalog.Find(id)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Сервис «%s» не найден в каталоге", id))
			return
		}
		presets = append(presets, p)
	}
	if len(presets) == 0 {
		writeError(w, http.StatusBadRequest, "Не выбраны сервисы каталога")
		return
	}
	iface := strings.TrimSpace(body.Interface)
	if iface == "" {
		for _, p := range presets {
			if !p.Blocks() {
				writeError(w, http.StatusBadRequest, "Выберите интерфейс назначения")
				return
			}
		}
	}

	results := make([]map[string]any, 0, len(presets))
	for _, p := range presets {
		target := iface
		if p.Blocks() {
			target = "block"
		}
		rules := make([]map[string]any, 0, len(p.Domains)+len(p.Subnets))
		for _, rule := range p.Rules() {
			rules = append(rules, map[string]any{
				"type": rule.Type, "rule": rule.Rule,
				"enable": true, "comment": "каталог: " + p.Name,
			})
		}
		lists := make([]map[string]any, 0, len(p.Lists))
		for _, url := range p.Lists {
			lists = append(lists, map[string]any{"url": url, "interval": 86400})
		}
		out, err := s.fircClient.CreateGroup(map[string]any{
			"name": p.Name, "interface": target, "enable": true,
			"rules": rules, "lists": lists,
		})
		if err != nil {
			fail := map[string]any{"id": p.ID, "name": p.Name, "error": err.Error()}
			var fe *firc.Error
			if errors.As(err, &fe) && fe.Field != "" {
				fail["field"] = fe.Field
			}
			results = append(results, fail)
			continue
		}
		s.audit.Log(s.currentUser(r), auth.ClientIP(r), "firc.group.create",
			fmt.Sprintf("%s (каталог, интерфейс %s)", p.Name, target))
		results = append(results, map[string]any{
			"id": p.ID, "name": p.Name, "ok": true, "group": out["id"],
		})
	}

	created := 0
	for _, res := range results {
		if ok, _ := res["ok"].(bool); ok {
			created++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "created": created})
}
