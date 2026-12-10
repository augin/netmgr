package qr

import (
	"image"
	_ "image/png" // регистрирует декодер PNG для сверки с qrencode
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestEncodeMatchesQrencode сверяет кодирование с эталоном qrencode:
// берём его матрицу, читаем выбранную им маску и сравниваем с нашей
// матрицей, построенной с той же маской. Уровень EC и данные должны
// совпасть побайтово. (Выбор маски у qrencode местами отклоняется от
// спецификации — поэтому сравниваем при равной маске.)
func TestEncodeMatchesQrencode(t *testing.T) {
	qre, err := exec.LookPath("qrencode")
	if err != nil {
		t.Skip("qrencode не найден — сверка пропущена")
	}
	cases := []string{
		"hi",
		"тест",
		"1234567890",
		strings.Repeat("a", 60),
		strings.Repeat("ab", 90), // граница версии 10 (смена счётчика бит)
		strings.Repeat("x", 250),
		strings.Repeat("конфиг ", 60), // многобайтовый UTF-8
		strings.Repeat("Zg", 300),
	}
	for _, text := range cases {
		ref := qrencodeMatrix(t, qre, text)
		mask := decodeMask(t, ref)
		version := (len(ref) - 17) / 4
		want := buildForced(t, text, version, mask)
		got, err := Encode(text)
		if err != nil {
			t.Fatalf("Encode(%d байт): %v", len(text), err)
		}
		if len(got) != len(ref) {
			t.Fatalf("размер %q: %d, ожидалось %d", text[:min(20, len(text))], len(got), len(ref))
		}
		// Наша матрица с выбранной нами маской должна совпасть с эталонной
		// при той же маске (данные, КИ, раскладка).
		if !matricesEqual(got, buildForced(t, text, version, decodeMask(t, got))) {
			t.Fatalf("наша маска даёт другую матрицу для %q", text[:min(20, len(text))])
		}
		if !matricesEqual(want, ref) {
			t.Fatalf("расхождение с qrencode (маска %d) для %q", mask, text[:min(20, len(text))])
		}
	}
}

// TestMaskChoiceGolden — выбор маски закреплён эталоном nayuki
// (реализация по спецификации ISO/IEC 18004).
func TestMaskChoiceGolden(t *testing.T) {
	cases := map[string]int{
		"hi":    2,
		"тест":  6,
		"12345": 2,
	}
	for text, want := range cases {
		m, err := Encode(text)
		if err != nil {
			t.Fatal(err)
		}
		if got := decodeMask(t, m); got != want {
			t.Errorf("%q: маска %d, ожидалась %d", text, got, want)
		}
	}
}

func matricesEqual(a, b [][]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for y := range a {
		if len(a[y]) != len(b[y]) {
			return false
		}
		for x := range a[y] {
			if a[y][x] != b[y][x] {
				return false
			}
		}
	}
	return true
}

// decodeMask читает номер маски из поля формата матрицы.
func decodeMask(t *testing.T, m [][]bool) int {
	t.Helper()
	get := func(x, y int) int {
		if m[y][x] {
			return 1
		}
		return 0
	}
	var bits int
	for i := 0; i < 6; i++ {
		bits |= get(8, i) << i
	}
	bits |= get(8, 7) << 6
	bits |= get(8, 8) << 7
	bits |= get(7, 8) << 8
	for i := 9; i < 15; i++ {
		bits |= get(14-i, 8) << i
	}
	bits ^= 0x5412
	return (bits >> 10) & 7
}

// buildForced строит матрицу для текста с заданными версией и маской.
func buildForced(t *testing.T, text string, version, mask int) [][]bool {
	t.Helper()
	data := []byte(text)
	var bb bitbuf
	bb.append(0x4, 4)
	cc := 8
	if version >= 10 {
		cc = 16
	}
	bb.append(uint32(len(data)), cc)
	for _, b := range data {
		bb.append(uint32(b), 8)
	}
	capacityBits := numDataCodewords(version) * 8
	bb.append(0, min(4, capacityBits-bb.len))
	bb.append(0, (8-bb.len%8)%8)
	for pad := 0xEC; bb.len < capacityBits; pad ^= 0xFD {
		bb.append(uint32(pad), 8)
	}
	c := &code{version: version, size: version*4 + 17,
		modules: make([][]bool, version*4+17), function: make([][]bool, version*4+17)}
	for i := range c.modules {
		c.modules[i] = make([]bool, c.size)
		c.function[i] = make([]bool, c.size)
	}
	c.drawFunctionPatterns()
	c.drawCodewords(c.addECCAndInterleave(bb.data))
	c.applyMask(mask)
	c.drawFormatBits(mask)
	return c.modules
}

// qrencodeMatrix строит эталонную матрицу через qrencode (PNG 1px/модуль).
func qrencodeMatrix(t *testing.T, qre, text string) [][]bool {
	t.Helper()
	dir := t.TempDir()
	pngPath := filepath.Join(dir, "ref.png")
	cmd := exec.Command(qre, "-o", pngPath, "-s", "1", "-m", "0", "-l", "M", "-8", text)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("qrencode: %v: %s", err, out)
	}
	f, err := os.Open(pngPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, _, err := image.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	b := img.Bounds()
	m := make([][]bool, b.Dy())
	for y := 0; y < b.Dy(); y++ {
		m[y] = make([]bool, b.Dx())
		for x := 0; x < b.Dx(); x++ {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			m[y][x] = (r+g+bl)/3 < 0x8000
		}
	}
	return m
}

// TestEncodeStructure — структурные проверки без внешних утилит.
func TestEncodeStructure(t *testing.T) {
	m, err := Encode("netmgr")
	if err != nil {
		t.Fatal(err)
	}
	size := len(m)
	if size != 21 { // версия 1
		t.Errorf("размер %d, ожидалась версия 1 (21)", size)
	}
	for _, c := range [][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}} {
		cx, cy := c[0]+3, c[1]+3
		if !m[cy][cx] {
			t.Error("центр поискового узора не тёмный")
		}
	}
	for i := 8; i < size-8; i++ {
		if m[6][i] != (i%2 == 0) || m[i][6] != (i%2 == 0) {
			t.Fatal("синхрополосы некорректны")
		}
	}
	if _, err := Encode(strings.Repeat("x", 3000)); err == nil {
		t.Error("ожидалась ошибка для избыточно длинных данных")
	}
}

// TestSVG — SVG строится и содержит тёмные модули.
func TestSVG(t *testing.T) {
	data, err := SVG("netmgr", 4)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasPrefix(s, "<svg") || !strings.Contains(s, `viewBox="0 0 29 29"`) {
		t.Errorf("некорректный SVG: %s", s[:min(120, len(s))])
	}
	if !strings.Contains(s, "M4 4h1v1h-1z") {
		t.Error("нет тёмных модулей")
	}
}
