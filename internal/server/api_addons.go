package server

import (
	"net/http"

	"netmgr/internal/addons"
	"netmgr/internal/auth"
)

// addonJobInfo формирует описание операции для API.
func addonJobInfo(job *addons.Job) map[string]any {
	if job == nil {
		return nil
	}
	return map[string]any{
		"id":          job.ID,
		"addon_id":    job.AddonID,
		"action":      job.Action,
		"running":     job.Running,
		"error":       job.Error,
		"started_at":  job.StartedAt,
		"finished_at": job.FinishedAt,
		"output":      job.Output(),
	}
}

// handleAddonsList возвращает список дополнений с состоянием.
func (s *Server) handleAddonsList(w http.ResponseWriter, r *http.Request) {
	list := addons.List()
	items := make([]map[string]any, 0, len(list))
	for _, a := range list {
		items = append(items, map[string]any{
			"addon":  a,
			"status": addons.Check(a),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"addons": items,
		"job":    addonJobInfo(s.addons.Job()),
	})
}

// handleAddonInstall запускает установку компонента.
func (s *Server) handleAddonInstall(w http.ResponseWriter, r *http.Request) {
	s.addonAction(w, r, "install")
}

// handleAddonRemove запускает удаление компонента.
func (s *Server) handleAddonRemove(w http.ResponseWriter, r *http.Request) {
	s.addonAction(w, r, "remove")
}

func (s *Server) addonAction(w http.ResponseWriter, r *http.Request, action string) {
	id := r.PathValue("id")
	var (
		job *addons.Job
		err error
	)
	if action == "install" {
		job, err = s.addons.Install(id)
	} else {
		job, err = s.addons.Remove(id)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(s.currentUser(r), auth.ClientIP(r), "addons."+action, id)
	writeJSON(w, http.StatusOK, map[string]any{"job": addonJobInfo(job)})
}
