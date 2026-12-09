package firewall

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Engine применяет правила nftables.
// Все правила живут в собственной таблице inet netmgr и не трогают
// чужие правила в системе.
type Engine struct {
	NFTBinary string
	RulesFile string
	Table     string
}

const defaultTable = "netmgr"

// RenderState собирает правила nftables по состоянию.
func RenderState(st *State) string {
	table := defaultTable
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", table)

	// Маскарад (NAT) для выбранных исходящих интерфейсов.
	b.WriteString("\tchain postrouting {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	if st.NATEnabled && len(st.NATInterfaces) > 0 {
		fmt.Fprintf(&b, "\t\t%s masquerade comment \"netmgr:nat\"\n", oifExpr(st.NATInterfaces))
	}
	b.WriteString("\t}\n")

	// Проброс портов: DNAT на входе.
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, p := range st.PortForwards {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\t\t%s%s dnat ip to %s:%d comment \"netmgr:pf:%s\"\n",
			iifExpr(p.Interface), protoPortExpr(p.Protocol, p.ExternalPort),
			p.TargetIP, p.TargetPort, p.ID)
	}
	b.WriteString("\t}\n")

	// Пропуск проброшенных соединений, если политика forward — drop.
	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority filter; policy accept;\n")
	b.WriteString("\t\tct state established,related accept comment \"netmgr:stateful\"\n")
	for _, p := range st.PortForwards {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\t\t%sct status dnat ip daddr %s %s accept comment \"netmgr:pf-accept:%s\"\n",
			iifExpr(p.Interface), p.TargetIP,
			protoPortExpr(p.Protocol, p.TargetPort), p.ID)
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

func oifExpr(ifaces []string) string {
	if len(ifaces) == 1 {
		return fmt.Sprintf("oifname %q", ifaces[0])
	}
	quoted := make([]string, len(ifaces))
	for i, name := range ifaces {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	return "oifname { " + strings.Join(quoted, ", ") + " }"
}

func iifExpr(iface string) string {
	if iface == "" {
		return ""
	}
	return fmt.Sprintf("iifname %q ", iface)
}

func protoPortExpr(proto string, port int) string {
	return fmt.Sprintf("%s dport %d", proto, port)
}

// Apply атомарно подменяет таблицу netmgr новым набором правил.
func (e *Engine) Apply(st *State) (string, error) {
	if err := st.NATEnabledCheck(); err != nil {
		return "", err
	}
	nft := e.nftBinary()
	// Убеждаемся, что таблица существует (ошибка «File exists» допустима).
	ensure := exec.Command(nft, "add", "table", "inet", e.table())
	_ = ensure.Run()

	rules := RenderState(st)
	// Полная подмена: delete + add в одной транзакции.
	payload := fmt.Sprintf("delete table inet %s\n%s", e.table(), rules)
	if e.RulesFile != "" {
		if err := os.WriteFile(e.RulesFile, []byte(payload), 0600); err != nil {
			return "", fmt.Errorf("запись файла правил: %w", err)
		}
	}

	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("применение правил nftables: %w: %s",
			err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Check проверяет правила без применения (nft -c).
func (e *Engine) Check(st *State) (string, error) {
	nft := e.nftBinary()
	payload := RenderState(st)
	cmd := exec.Command(nft, "--check", "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Dump возвращает текущие правила таблицы (для страницы «Состояние»).
func (e *Engine) Dump() (string, error) {
	nft := e.nftBinary()
	cmd := exec.Command(nft, "list", "table", "inet", e.table())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("чтение таблицы inet %s: %w: %s",
			e.table(), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (e *Engine) nftBinary() string {
	if e.NFTBinary != "" {
		if p, err := exec.LookPath(e.NFTBinary); err == nil {
			return p
		}
		return e.NFTBinary
	}
	for _, candidate := range []string{"nft", "/usr/sbin/nft", "/sbin/nft"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return "nft"
}

func (e *Engine) table() string {
	if e.Table == "" {
		return defaultTable
	}
	return e.Table
}

// NATEnabledCheck — валидация состояния перед применением.
func (s *State) NATEnabledCheck() error {
	return ValidateNAT(s.NATEnabled, s.NATInterfaces)
}
