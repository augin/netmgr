package vpn

import "testing"

func TestAWGVersion(t *testing.T) {
	cases := []struct {
		name string
		tun  Tunnel
		want string
	}{
		{"нет обфускации", Tunnel{}, "wg"},
		{"сигнатура I1-I5", Tunnel{Amnezia: &AmneziaParams{
			Jc: 4, H1: 1, H2: 2, H3: 3, H4: 4, I1: "<r 10>"}}, "AWG 1.5"},
		{"все H заданы", Tunnel{Amnezia: &AmneziaParams{
			Jc: 4, H1: 1, H2: 2, H3: 3, H4: 4}}, "AWG 1.0"},
		{"H-диапазон (импорт)", Tunnel{
			Amnezia: &AmneziaParams{Jc: 4},
			Extra:   []KV{{Key: "h1", Value: "100-200"}}}, "AWG 2.0"},
		{"флаг 3.1 (импорт)", Tunnel{
			Amnezia: &AmneziaParams{Jc: 4, I1: "x"},
			Extra:   []KV{{Key: "RandomTrailers", Value: "on"}}}, "AWG 3.1"},
		{"параметр 3.0 (импорт)", Tunnel{
			Amnezia: &AmneziaParams{Jc: 4, I1: "x"},
			Extra:   []KV{{Key: "ContentPaddingAddition", Value: "12"}}}, "AWG 3.0"},
		{"3.1 важнее I", Tunnel{
			Amnezia: &AmneziaParams{Jc: 4, I1: "x"},
			Extra: []KV{{Key: "DisableCookies", Value: "on"},
				{Key: "h1", Value: "1-2"}}}, "AWG 3.1"},
	}
	for _, c := range cases {
		tun := c.tun
		if got := tun.AWGVersion(); got != c.want {
			t.Errorf("%s: %s, ожидалось %s", c.name, got, c.want)
		}
	}
}
