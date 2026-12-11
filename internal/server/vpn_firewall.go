package server

import (
	"fmt"
	"sort"
	"strings"

	"netmgr/internal/firewall"
	"netmgr/internal/vpn"
)

// vpnRulePrefix — начало идентификаторов правил файрвола, которые netmgr
// ведёт сам для серверов VPN.
const vpnRulePrefix = "vpnsrv-"

// SyncVPNServerRules приводит правила файрвола в соответствие серверам
// VPN: пока сервер работает, его порт подключения разрешён входящим
// трафиком; после выключения сервера правило выключается, после
// удаления сервера — убирается. Пользовательские правила не трогаются.
func (s *Server) SyncVPNServerRules() error {
	want := map[string]firewall.FilterRule{}
	for _, e := range vpn.ListAll() {
		t := e.Tunnel
		if t.ListenPort <= 0 {
			continue // клиентский туннель слушать нечего
		}
		id := vpnRulePrefix + e.Kind + "-" + t.ID
		name := strings.TrimSpace(t.Name)
		if name == "" {
			name = t.ID
		}
		if len(name) > 40 {
			name = name[:40]
		}
		rule := firewall.FilterRule{
			ID:          id,
			Name:        "VPN-сервер «" + name + "»",
			Enabled:     vpn.Status(e.Kind, t.ID).Up,
			Direction:   firewall.DirInput,
			Action:      firewall.ActionAccept,
			Protocol:    firewall.ProtoUDP,
			DstPortOp:   firewall.PortEq,
			DstPortFrom: t.ListenPort,
		}
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("правило сервера VPN %s: %w", t.ID, err)
		}
		want[id] = rule
	}

	st := s.currentState()
	changed := false
	rules := make([]firewall.FilterRule, 0, len(st.Filter.Rules)+len(want))
	for _, r := range st.Filter.Rules {
		if !strings.HasPrefix(r.ID, vpnRulePrefix) {
			rules = append(rules, r)
			continue
		}
		w, ok := want[r.ID]
		if !ok {
			changed = true // сервер удалён — правило убираем
			continue
		}
		delete(want, r.ID)
		if r != w {
			changed = true // порт, имя или состояние сервера изменились
		}
		rules = append(rules, w)
	}

	// Правила новых серверов — в конец списка.
	rest := make([]string, 0, len(want))
	for id := range want {
		rest = append(rest, id)
	}
	sort.Strings(rest)
	for _, id := range rest {
		rules = append(rules, want[id])
		changed = true
	}
	if !changed {
		return nil
	}
	st.Filter.Rules = rules
	st.Filter.Normalize()
	if err := st.Filter.Validate(); err != nil {
		return err
	}
	return s.applyState(st)
}
