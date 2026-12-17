package vpn

import (
	"regexp"
	"strings"
)

// rangePattern — H-значение в диапазоне «min-max» (AWG 2.0).
var rangePattern = regexp.MustCompile(`^\d+-\d+$`)

// awg30Params — параметры AmneziaWG 3.0 (строки ключей, нижний регистр).
var awg30Params = map[string]bool{
	"headerprotectionkey":    true,
	"contentpaddingaddition": true,
	"rekeyaftertime":         true,
	"rekeytimeout":           true,
	"rejectaftertime":        true,
	"keepalivetimeout":       true,
	"maxhandshakeattempts":   true,
}

// AWGVersion — версия протокола конфига. Порт ClassifyAWGVersion из
// awg-manager (internal/tunnel/config/classify.go):3.1 > 3.0 > 2.0 >
// 1.5 > 1.0 > wg. Параметры 3.0/3.1 и H-диапазоны распознаются по
// Extra — так попадают импортированные конфиги.
func (t *Tunnel) AWGVersion() string {
	if t == nil {
		return "wg"
	}
	if t.Amnezia == nil && len(t.Extra) == 0 {
		return "wg"
	}
	a := t.Amnezia
	var awg31, awg30, rangeH bool
	if a != nil {
		awg31 = a.RandomTrailers || a.DisableCookies
		awg30 = a.HeaderProtectionKey != "" || a.ContentPaddingAddition != "" ||
			a.RekeyAfterTime != "" || a.RekeyTimeout != "" ||
			a.RejectAfterTime != "" || a.KeepaliveTimeout != "" ||
			a.MaxHandshakeAttempts != ""
		rangeH = a.H1Range != "" || a.H2Range != "" || a.H3Range != "" || a.H4Range != ""
	}
	// Параметры 3.0/3.1 и H-диапазоны в Extra — для конфигов,
	// импортированных до появления явных полей.
	for _, kv := range t.Extra {
		k := strings.ToLower(strings.TrimSpace(kv.Key))
		switch {
		case k == "randomtrailers" || k == "disablecookies":
			awg31 = true
		case awg30Params[k]:
			awg30 = true
		case k == "h1" || k == "h2" || k == "h3" || k == "h4":
			if rangePattern.MatchString(strings.TrimSpace(kv.Value)) {
				rangeH = true
			}
		}
	}
	if a == nil && !rangeH {
		return "wg"
	}
	if awg31 {
		return "AWG 3.1"
	}
	if awg30 {
		return "AWG 3.0"
	}
	if rangeH {
		return "AWG 2.0"
	}
	if a.I1 != "" || a.I2 != "" || a.I3 != "" || a.I4 != "" || a.I5 != "" {
		return "AWG 1.5"
	}
	if a.H1 > 0 && a.H2 > 0 && a.H3 > 0 && a.H4 > 0 {
		return "AWG 1.0"
	}
	return "wg"
}
