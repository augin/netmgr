// Package qr: генератор QR-кодов (Model 2) без внешних зависимостей —
// только стандартная библиотека. Байтовый режим, уровень коррекции M,
// версии 1–40. Алгоритм и таблицы соответствуют ISO/IEC 18004.
package qr

import (
	"fmt"
	"strings"
)

// Код уровня коррекции M (Medium, ~15%) в поле формата.
const formatBitsM = 0

// eccPerBlockM — кодов коррекции на блок по версиям 1…40 (индекс 0 — заглушка).
var eccPerBlockM = [41]int{
	-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
	26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
}

// numBlocksM — число блоков коррекции по версиям 1…40 (индекс 0 — заглушка).
var numBlocksM = [41]int{
	-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
	17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
}

// Encode возвращает матрицу QR-кода для текста (true — тёмный модуль).
// Размер матрицы — version*4+17.
func Encode(text string) ([][]bool, error) {
	return EncodeBytes([]byte(text))
}

// EncodeBytes возвращает матрицу QR-кода для байтов (байтовый режим).
func EncodeBytes(data []byte) ([][]bool, error) {
	version := 0
	for v := 1; v <= 40; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		if 4+ccBits+8*len(data) <= numDataCodewords(v)*8 {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, fmt.Errorf("данные не помещаются в QR-код")
	}

	// Поток бит: индикатор режима, длина, данные.
	var bb bitbuf
	bb.append(0x4, 4) // байтовый режим
	ccBits := 8
	if version >= 10 {
		ccBits = 16
	}
	bb.append(uint32(len(data)), ccBits)
	for _, b := range data {
		bb.append(uint32(b), 8)
	}
	// Терминатор и заполнение до границы блока данных.
	capacityBits := numDataCodewords(version) * 8
	bb.append(0, min(4, capacityBits-bb.len))
	bb.append(0, (8-bb.len%8)%8)
	for pad := 0xEC; bb.len < capacityBits; pad ^= 0xFD { // 0xEC, 0x11, 0xEC…
		bb.append(uint32(pad), 8)
	}

	c := &code{
		version:  version,
		size:     version*4 + 17,
		modules:  make([][]bool, version*4+17),
		function: make([][]bool, version*4+17),
	}
	for i := range c.modules {
		c.modules[i] = make([]bool, c.size)
		c.function[i] = make([]bool, c.size)
	}
	c.drawFunctionPatterns()
	codewords := c.addECCAndInterleave(bb.data)
	c.drawCodewords(codewords)

	// Выбор маски по минимальному штрафу.
	bestMask, bestPenalty := 0, -1
	for m := 0; m < 8; m++ {
		c.applyMask(m)
		c.drawFormatBits(m)
		p := c.penalty()
		if bestPenalty < 0 || p < bestPenalty {
			bestMask, bestPenalty = m, p
		}
		c.applyMask(m) // снимает маску
	}
	c.applyMask(bestMask)
	c.drawFormatBits(bestMask)
	return c.modules, nil
}

// numRawDataModules — число бит данных версии (включая остаточные).
func numRawDataModules(ver int) int {
	result := (16*ver+128)*ver + 64
	if ver >= 2 {
		numAlign := ver/7 + 2
		result -= (25*numAlign-10)*numAlign - 55
		if ver >= 7 {
			result -= 36
		}
	}
	return result
}

// numDataCodewords — число байтов данных версии на уровне M.
func numDataCodewords(ver int) int {
	return numRawDataModules(ver)/8 - eccPerBlockM[ver]*numBlocksM[ver]
}

// bitbuf — накопитель бит.
type bitbuf struct {
	data []byte
	len  int
}

func (b *bitbuf) append(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		if b.len%8 == 0 {
			b.data = append(b.data, 0)
		}
		if val>>uint(i)&1 == 1 {
			b.data[b.len/8] |= 0x80 >> uint(b.len%8)
		}
		b.len++
	}
}

// code — строящийся QR-код.
type code struct {
	version  int
	size     int
	modules  [][]bool
	function [][]bool
	mask     int
}

func (c *code) setFunction(x, y int, dark bool) {
	if x < 0 || y < 0 || x >= c.size || y >= c.size {
		return
	}
	c.modules[y][x] = dark
	c.function[y][x] = true
}

func (c *code) drawFunctionPatterns() {
	// Синхрополосы.
	for i := 0; i < c.size; i++ {
		c.setFunction(6, i, i%2 == 0)
		c.setFunction(i, 6, i%2 == 0)
	}
	// Поисковые узоры.
	c.drawFinder(3, 3)
	c.drawFinder(c.size-4, 3)
	c.drawFinder(3, c.size-4)
	// Узоры выравнивания.
	pos := c.alignmentPositions()
	skips := map[[2]int]bool{{0, 0}: true, {0, len(pos) - 1}: true, {len(pos) - 1, 0}: true}
	for i, x := range pos {
		for j, y := range pos {
			if skips[[2]int{i, j}] {
				continue
			}
			c.drawAlignment(x, y)
		}
	}
	c.drawFormatBits(0) // заглушка, перезапишется при выборе маски
	c.drawVersion()
}

func (c *code) drawFinder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			d := max(abs(dx), abs(dy))
			c.setFunction(cx+dx, cy+dy, d != 2 && d != 4)
		}
	}
}

func (c *code) drawAlignment(cx, cy int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			c.setFunction(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
		}
	}
}

// alignmentPositions — позиции узоров выравнивания (по версии).
func (c *code) alignmentPositions() []int {
	if c.version == 1 {
		return nil
	}
	numAlign := c.version/7 + 2
	step := (c.version*8 + numAlign*3 + 5) / (numAlign*4 - 4) * 2
	out := make([]int, 0, numAlign)
	for i := 0; i < numAlign-1; i++ {
		out = append(out, c.size-7-i*step)
	}
	out = append(out, 6)
	// Разворот: [6, …, size-7] — по возрастанию.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (c *code) drawFormatBits(mask int) {
	data := formatBitsM<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412

	// Первая копия.
	for i := 0; i < 6; i++ {
		c.setFunction(8, i, getBit(bits, i))
	}
	c.setFunction(8, 7, getBit(bits, 6))
	c.setFunction(8, 8, getBit(bits, 7))
	c.setFunction(7, 8, getBit(bits, 8))
	for i := 9; i < 15; i++ {
		c.setFunction(14-i, 8, getBit(bits, i))
	}
	// Вторая копия.
	for i := 0; i < 8; i++ {
		c.setFunction(c.size-1-i, 8, getBit(bits, i))
	}
	for i := 8; i < 15; i++ {
		c.setFunction(8, c.size-15+i, getBit(bits, i))
	}
	c.setFunction(8, c.size-8, true) // всегда тёмный модуль
}

func (c *code) drawVersion() {
	if c.version < 7 {
		return
	}
	rem := c.version
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ ((rem >> 11) * 0x1F25)
	}
	bits := c.version<<12 | rem
	for i := 0; i < 18; i++ {
		bit := getBit(bits, i)
		a := c.size - 11 + i%3
		b := i / 3
		c.setFunction(a, b, bit)
		c.setFunction(b, a, bit)
	}
}

// addECCAndInterleave добавляет коды коррекции и перемешивает блоки.
func (c *code) addECCAndInterleave(data []byte) []byte {
	numBlocks := numBlocksM[c.version]
	blockECC := eccPerBlockM[c.version]
	rawCodewords := numRawDataModules(c.version) / 8
	numShort := numBlocks - rawCodewords%numBlocks
	shortLen := rawCodewords / numBlocks

	divisor := rsDivisor(blockECC)
	blocks := make([][]byte, 0, numBlocks)
	k := 0
	for i := 0; i < numBlocks; i++ {
		datLen := shortLen - blockECC
		if i >= numShort {
			datLen++
		}
		dat := append([]byte(nil), data[k:k+datLen]...)
		k += datLen
		ecc := rsRemainder(dat, divisor)
		if i < numShort {
			dat = append(dat, 0) // байт-заполнитель короткого блока
		}
		blocks = append(blocks, append(dat, ecc...))
	}

	result := make([]byte, 0, rawCodewords)
	for i := 0; i < len(blocks[0]); i++ {
		for j, blk := range blocks {
			// Пропуск байта-заполнителя в коротких блоках.
			if i != shortLen-blockECC || j >= numShort {
				result = append(result, blk[i])
			}
		}
	}
	return result
}

// drawCodewords раскладывает биты по матрице «зигзагом».
func (c *code) drawCodewords(data []byte) {
	i := 0
	for right := c.size - 1; right >= 1; right -= 2 {
		// Пара столбцов; у синхрополосы (6) сдвиг влево на 1.
		col := right
		if col <= 6 {
			col--
		}
		for vert := 0; vert < c.size; vert++ {
			for j := 0; j < 2; j++ {
				x := col - j
				upward := (col+1)&2 == 0
				y := c.size - 1 - vert
				if !upward {
					y = vert
				}
				if !c.function[y][x] && i < len(data)*8 {
					c.modules[y][x] = getBit(int(data[i>>3]), 7-(i&7))
					i++
				}
			}
		}
	}
}

var maskPatterns = [8]func(x, y int) int{
	func(x, y int) int { return (x + y) % 2 },
	func(x, y int) int { return y % 2 },
	func(x, y int) int { return x % 3 },
	func(x, y int) int { return (x + y) % 3 },
	func(x, y int) int { return (x/3 + y/2) % 2 },
	func(x, y int) int { return x*y%2 + x*y%3 },
	func(x, y int) int { return (x*y%2 + x*y%3) % 2 },
	func(x, y int) int { return ((x+y)%2 + x*y%3) % 2 },
}

// applyMask накладывает/снимает маску (повторный вызов снимает).
func (c *code) applyMask(mask int) {
	f := maskPatterns[mask]
	for y := 0; y < c.size; y++ {
		for x := 0; x < c.size; x++ {
			if !c.function[y][x] && f(x, y) == 0 {
				c.modules[y][x] = !c.modules[y][x]
			}
		}
	}
}

// Штрафы за маску (ISO/IEC 18004).
const (
	penaltyN1 = 3
	penaltyN2 = 3
	penaltyN3 = 40
	penaltyN4 = 10
)

func (c *code) penalty() int {
	result := 0
	size := c.size
	m := c.modules

	// Строки: серии одинакового цвета и «поисковые» узоры.
	for y := 0; y < size; y++ {
		runColor := false
		runLen := 0
		var hist [7]int
		for x := 0; x < size; x++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					result += penaltyN1
				} else if runLen > 5 {
					result++
				}
			} else {
				addHist(&hist, runLen, size)
				if !runColor {
					result += countPatterns(hist) * penaltyN3
				}
				runColor = m[y][x]
				runLen = 1
			}
		}
		result += terminateCount(runColor, runLen, &hist, size) * penaltyN3
	}
	// Столбцы: аналогично.
	for x := 0; x < size; x++ {
		runColor := false
		runLen := 0
		var hist [7]int
		for y := 0; y < size; y++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					result += penaltyN1
				} else if runLen > 5 {
					result++
				}
			} else {
				addHist(&hist, runLen, size)
				if !runColor {
					result += countPatterns(hist) * penaltyN3
				}
				runColor = m[y][x]
				runLen = 1
			}
		}
		result += terminateCount(runColor, runLen, &hist, size) * penaltyN3
	}
	// Блоки 2×2 одного цвета.
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			if m[y][x] == m[y][x+1] && m[y][x] == m[y+1][x] && m[y][x] == m[y+1][x+1] {
				result += penaltyN2
			}
		}
	}
	// Баланс тёмных и светлых модулей.
	dark := 0
	for _, row := range m {
		for _, v := range row {
			if v {
				dark++
			}
		}
	}
	total := size * size
	k := (abs(dark*20-total*10)+total-1)/total - 1
	result += k * penaltyN4
	return result
}

// addHist добавляет длину серии в кольцевой буфер (hist[0] — последняя).
// Начальная серия светлых модулей учитывает тихую зону символа.
func addHist(hist *[7]int, run, size int) {
	if hist[0] == 0 {
		run += size
	}
	copy(hist[1:], hist[:6])
	hist[0] = run
}

func countPatterns(hist [7]int) int {
	n := hist[1]
	core := n > 0 && hist[2] == n && hist[4] == n && hist[5] == n && hist[3] == n*3
	count := 0
	if core && hist[0] >= n*4 && hist[6] >= n {
		count++
	}
	if core && hist[6] >= n*4 && hist[0] >= n {
		count++
	}
	return count
}

func terminateCount(runColor bool, runLen int, hist *[7]int, size int) int {
	if runColor {
		addHist(hist, runLen, size)
		runLen = 0
	}
	runLen += size
	addHist(hist, runLen, size)
	return countPatterns(*hist)
}

// rsDivisor — порождающий многочлен Reed-Solomon степени degree.
func rsDivisor(degree int) []byte {
	result := make([]byte, degree-1)
	result = append(result, 1) // x^0
	root := 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			result[j] = byte(rsMultiply(int(result[j]), root))
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = rsMultiply(root, 0x02)
	}
	return result
}

// rsRemainder — остаток от деления данных на порождающий многочлен.
func rsRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := int(b ^ result[0])
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, coef := range divisor {
			result[i] ^= byte(rsMultiply(int(coef), factor))
		}
	}
	return result
}

// rsMultiply — умножение в поле GF(2^8) по модулю 0x11D.
func rsMultiply(x, y int) int {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ ((z >> 7) * 0x11D)
		z ^= (y >> i & 1) * x
	}
	return z
}

func getBit(x, i int) bool {
	return x>>uint(i)&1 == 1
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// SVG возвращает QR-код для текста как SVG-документ.
// quiet — размер тихой зоны в модулях (обычно 4).
func SVG(text string, quiet int) ([]byte, error) {
	m, err := Encode(text)
	if err != nil {
		return nil, err
	}
	size := len(m)
	if quiet < 0 {
		quiet = 0
	}
	dim := size + quiet*2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, dim, dim)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if m[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return []byte(b.String()), nil
}
