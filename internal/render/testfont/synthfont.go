package testfont

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// BuildSyntheticCJKTTF synthesizes a 100% original, zero-third-party, spec-compliant TrueType
// (.ttf) font binary strictly for offline unit tests and bare-container loopback demos where no
// licensed CJK system font is installed.
//
// It includes crisp vector outlines for printable ASCII (0x20..0x7E), common Chinese punctuation,
// and all UI/test CJK runes while intentionally leaving Emoji and unassigned codepoints unmapped
// so missing-glyph handling is tested authentically.
func BuildSyntheticCJKTTF() []byte {
	glyphs := buildBaseASCIIGlyphs()
	for _, r := range syntheticCJKRunes {
		if _, exists := glyphs[r]; !exists {
			glyphs[r] = makeStructuredCJKGlyph(r)
		}
	}
	return compileTrueTypeFont(glyphs, "KoiGoSynthCJK")
}

// BuildLatinOnlyTTF synthesizes a valid TrueType (.ttf) containing ONLY printable ASCII glyphs
// (zero CJK coverage) for verifying that LoadFontBundle rejects Latin-only fonts cleanly (§4.2).
func BuildLatinOnlyTTF() []byte {
	return compileTrueTypeFont(buildBaseASCIIGlyphs(), "KoiGoSynthLatinOnly")
}

// syntheticCJKRunes covers all Chinese characters used in KoiGo UI headers, columns, statuses,
// footers, and A22/A24 synthetic node names (strictly original programmatic contours).
const syntheticCJKRunes = "…·×（）：，、【】—测试节点延迟下载状态完成失败序号排序可用不可用平均峰值任务后端秒线程页单位时间统计有效原始顺序升序降序输入历史默认部分取消中断排队运行超时缺失冲突无数据无效香港新加坡日本美国台湾中转普通用户演示主干线路重名极速快慢稳定账目计划结算仅下发暂不展示十进制二进制说明第本总计处理成功错误异常解析初始化连接授权范围个为且已子集单列逐趋势不工作量"

type rectBox struct {
	x0, y0, x1, y1 int16
}

type synthGlyph struct {
	advance uint16
	lsb     int16
	boxes   []rectBox
}

// 5x7 crisp bitmap patterns for ASCII 0x20..0x7E (each byte is 5-bit row, top to bottom).
var ascii5x7 = map[rune][7]uint8{
	' ':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'!':  {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04},
	'"':  {0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00},
	'#':  {0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00},
	'$':  {0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04},
	'%':  {0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03},
	'&':  {0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D},
	'\'': {0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00},
	'(':  {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')':  {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'*':  {0x00, 0x0A, 0x04, 0x1F, 0x04, 0x0A, 0x00},
	'+':  {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	',':  {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	'-':  {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'.':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06},
	'/':  {0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10},
	'0':  {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1':  {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2':  {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F},
	'3':  {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4':  {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5':  {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6':  {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8':  {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9':  {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	':':  {0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00},
	';':  {0x00, 0x06, 0x06, 0x00, 0x06, 0x04, 0x08},
	'<':  {0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02},
	'=':  {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
	'>':  {0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08},
	'?':  {0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04},
	'@':  {0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E},
	'A':  {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B':  {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C':  {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D':  {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G':  {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H':  {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I':  {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J':  {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},
	'K':  {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L':  {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M':  {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N':  {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O':  {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P':  {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q':  {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R':  {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S':  {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T':  {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W':  {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X':  {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y':  {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'[':  {0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E},
	'\\': {0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01},
	']':  {0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E},
	'^':  {0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00},
	'_':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F},
	'`':  {0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00},
	'a':  {0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F},
	'b':  {0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E},
	'c':  {0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E},
	'd':  {0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F},
	'e':  {0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E},
	'f':  {0x06, 0x08, 0x1C, 0x08, 0x08, 0x08, 0x08},
	'g':  {0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E},
	'h':  {0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11},
	'i':  {0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E},
	'j':  {0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C},
	'k':  {0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12},
	'l':  {0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'm':  {0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11},
	'n':  {0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11},
	'o':  {0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E},
	'p':  {0x00, 0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10},
	'q':  {0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x01},
	'r':  {0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10},
	's':  {0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E},
	't':  {0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06},
	'u':  {0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D},
	'v':  {0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'w':  {0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A},
	'x':  {0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11},
	'y':  {0x00, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'z':  {0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F},
	'{':  {0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02},
	'|':  {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'}':  {0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08},
	'~':  {0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00},
	'…':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x15},
	'·':  {0x00, 0x00, 0x00, 0x06, 0x06, 0x00, 0x00},
	'×':  {0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x00},
	'²':  {0x0C, 0x02, 0x04, 0x0E, 0x00, 0x00, 0x00},
}

func bitmapToBoxes(rows [7]uint8, cellW, cellH, offX, offY int16) []rectBox {
	var boxes []rectBox
	for r := 0; r < 7; r++ {
		bits := rows[r]
		y0 := offY + int16(6-r)*cellH
		y1 := y0 + cellH
		for c := 0; c < 5; {
			if (bits & (1 << (4 - c))) == 0 {
				c++
				continue
			}
			start := c
			for c < 5 && (bits&(1<<(4-c))) != 0 {
				c++
			}
			boxes = append(boxes, rectBox{
				x0: offX + int16(start)*cellW,
				y0: y0,
				x1: offX + int16(c)*cellW,
				y1: y1,
			})
		}
	}
	return boxes
}

func buildBaseASCIIGlyphs() map[rune]synthGlyph {
	out := make(map[rune]synthGlyph, len(ascii5x7))
	for r, bm := range ascii5x7 {
		out[r] = synthGlyph{
			advance: 600,
			lsb:     50,
			boxes:   bitmapToBoxes(bm, 96, 106, 50, 0),
		}
	}
	return out
}

// makeStructuredCJKGlyph creates a deterministic, full-width (1000-unit) stroke-bar glyph
// uniquely shaped per rune codepoint so CJK text renders with realistic full-width metrics
// and distinct non-tofu shapes in bare CI environments.
func makeStructuredCJKGlyph(r rune) synthGlyph {
	switch r {
	case '（', '【':
		return synthGlyph{advance: 1000, lsb: 180, boxes: []rectBox{{220, 40, 320, 740}, {220, 660, 460, 740}, {220, 40, 460, 120}}}
	case '）', '】':
		return synthGlyph{advance: 1000, lsb: 180, boxes: []rectBox{{680, 40, 780, 740}, {540, 660, 780, 740}, {540, 40, 780, 120}}}
	case '：':
		return synthGlyph{advance: 1000, lsb: 380, boxes: []rectBox{{420, 460, 560, 600}, {420, 140, 560, 280}}}
	case '，', '、':
		return synthGlyph{advance: 1000, lsb: 320, boxes: []rectBox{{400, 60, 560, 220}}}
	case '—':
		return synthGlyph{advance: 1000, lsb: 80, boxes: []rectBox{{80, 340, 920, 420}}}
	}
	// Deterministic horizontal + vertical stroke composition inside [90..910] x [60..760].
	seed := uint32(r) * 2654435761
	var boxes []rectBox
	// Top & mid strokes.
	boxes = append(boxes, rectBox{110, 650, 890, 725})
	if seed&1 != 0 {
		boxes = append(boxes, rectBox{150, 420, 850, 490})
	} else {
		boxes = append(boxes, rectBox{130, 340, 470, 415}, rectBox{530, 340, 870, 415})
	}
	if seed&2 != 0 {
		boxes = append(boxes, rectBox{110, 110, 890, 185})
	} else {
		boxes = append(boxes, rectBox{220, 110, 780, 185})
	}
	// Vertical / radical strokes.
	if seed&4 != 0 {
		boxes = append(boxes, rectBox{460, 90, 540, 740})
	} else {
		boxes = append(boxes, rectBox{200, 120, 275, 700}, rectBox{725, 120, 800, 700})
	}
	if seed&8 != 0 {
		boxes = append(boxes, rectBox{220, 250, 780, 315})
	}
	return synthGlyph{
		advance: 1000,
		lsb:     90,
		boxes:   boxes,
	}
}

type ttfTable struct {
	tag  string
	data []byte
}

func compileTrueTypeFont(glyphMap map[rune]synthGlyph, familyName string) []byte {
	const (
		unitsPerEm = 1000
		ascent     = 820
		descent    = -180
	)

	// Sort all mapped runes strictly ascending for cmap format 4 / 12.
	runes := make([]rune, 0, len(glyphMap))
	for r := range glyphMap {
		runes = append(runes, r)
	}
	sort.Slice(runes, func(i, j int) bool { return runes[i] < runes[j] })

	// Glyph 0 is .notdef; glyphs 1..N correspond to runes[0..N-1].
	allGlyphs := make([]synthGlyph, 0, len(runes)+1)
	allGlyphs = append(allGlyphs, synthGlyph{
		advance: 600,
		lsb:     50,
		boxes:   []rectBox{{50, 0, 550, 70}, {50, 680, 550, 750}, {50, 0, 120, 750}, {480, 0, 550, 750}},
	})
	for _, r := range runes {
		allGlyphs = append(allGlyphs, glyphMap[r])
	}
	numGlyphs := len(allGlyphs)

	// Build glyf and loca (format 1 = 32-bit offsets).
	var glyfBuf bytes.Buffer
	locaOffsets := make([]uint32, numGlyphs+1)
	var maxPts, maxContours uint16
	for i, g := range allGlyphs {
		locaOffsets[i] = uint32(glyfBuf.Len())
		if len(g.boxes) > 0 {
			encoded := encodeSimpleGlyph(g.boxes)
			glyfBuf.Write(encoded)
			for glyfBuf.Len()%4 != 0 {
				glyfBuf.WriteByte(0)
			}
			pts := uint16(len(g.boxes) * 4)
			cnt := uint16(len(g.boxes))
			if pts > maxPts {
				maxPts = pts
			}
			if cnt > maxContours {
				maxContours = cnt
			}
		}
	}
	locaOffsets[numGlyphs] = uint32(glyfBuf.Len())

	var locaBuf bytes.Buffer
	for _, off := range locaOffsets {
		_ = binary.Write(&locaBuf, binary.BigEndian, off)
	}

	// Build hmtx.
	var hmtxBuf bytes.Buffer
	var maxAdv uint16
	for _, g := range allGlyphs {
		if g.advance > maxAdv {
			maxAdv = g.advance
		}
		_ = binary.Write(&hmtxBuf, binary.BigEndian, g.advance)
		_ = binary.Write(&hmtxBuf, binary.BigEndian, g.lsb)
	}

	// Build cmap (format 12 segmented coverage covering all BMP & astral runes cleanly).
	cmapData := buildCmapFormat12(runes)

	descentU16 := uint16(int32(descent) & 0xFFFF)

	// Build head (54 bytes; checkSumAdjustment patched at the end).
	headData := make([]byte, 54)
	binary.BigEndian.PutUint32(headData[0:4], 0x00010000)   // version 1.0
	binary.BigEndian.PutUint32(headData[4:8], 0x00010000)   // fontRevision
	binary.BigEndian.PutUint32(headData[12:16], 0x5F0F3CF5) // magicNumber
	binary.BigEndian.PutUint16(headData[16:18], 0x000B)     // flags
	binary.BigEndian.PutUint16(headData[18:20], unitsPerEm)
	binary.BigEndian.PutUint16(headData[36:38], 0)          // xMin
	binary.BigEndian.PutUint16(headData[38:40], descentU16) // yMin
	binary.BigEndian.PutUint16(headData[40:42], 1000)       // xMax
	binary.BigEndian.PutUint16(headData[42:44], ascent)     // yMax
	binary.BigEndian.PutUint16(headData[46:48], 8)          // lowestRecPPEM
	binary.BigEndian.PutUint16(headData[48:50], 2)          // fontDirectionHint
	binary.BigEndian.PutUint16(headData[50:52], 1)          // indexToLocFormat = 1 (32-bit)
	binary.BigEndian.PutUint16(headData[52:54], 0)          // glyphDataFormat

	// Build hhea (36 bytes).
	hheaData := make([]byte, 36)
	binary.BigEndian.PutUint32(hheaData[0:4], 0x00010000)
	binary.BigEndian.PutUint16(hheaData[4:6], ascent)
	binary.BigEndian.PutUint16(hheaData[6:8], descentU16)
	binary.BigEndian.PutUint16(hheaData[8:10], 0) // lineGap
	binary.BigEndian.PutUint16(hheaData[10:12], maxAdv)
	binary.BigEndian.PutUint16(hheaData[18:20], 1000) // xMaxExtent
	binary.BigEndian.PutUint16(hheaData[20:22], 1)    // caretSlopeRise
	binary.BigEndian.PutUint16(hheaData[34:36], uint16(numGlyphs))

	// Build maxp (32 bytes, version 1.0).
	maxpData := make([]byte, 32)
	binary.BigEndian.PutUint32(maxpData[0:4], 0x00010000)
	binary.BigEndian.PutUint16(maxpData[4:6], uint16(numGlyphs))
	binary.BigEndian.PutUint16(maxpData[6:8], maxPts)
	binary.BigEndian.PutUint16(maxpData[8:10], maxContours)
	binary.BigEndian.PutUint16(maxpData[14:16], 1) // maxZones

	// Build OS/2 (78 bytes, version 1).
	os2Data := make([]byte, 78)
	binary.BigEndian.PutUint16(os2Data[0:2], 1)   // version 1
	binary.BigEndian.PutUint16(os2Data[2:4], 700) // xAvgCharWidth
	binary.BigEndian.PutUint16(os2Data[4:6], 400) // usWeightClass (Regular)
	binary.BigEndian.PutUint16(os2Data[6:8], 5)   // usWidthClass (Medium)
	binary.BigEndian.PutUint16(os2Data[62:64], 0x0040)
	binary.BigEndian.PutUint16(os2Data[64:66], 0x0020)
	binary.BigEndian.PutUint16(os2Data[66:68], 0xFFFF)
	binary.BigEndian.PutUint16(os2Data[68:70], ascent)
	binary.BigEndian.PutUint16(os2Data[70:72], descentU16)
	binary.BigEndian.PutUint16(os2Data[74:76], ascent)
	binary.BigEndian.PutUint16(os2Data[76:78], uint16(-descent))

	// Build post (32 bytes, version 3.0).
	postData := make([]byte, 32)
	binary.BigEndian.PutUint32(postData[0:4], 0x00030000)

	// Build minimal name table.
	nameData := buildNameTable(familyName)

	tables := []ttfTable{
		{tag: "OS/2", data: os2Data},
		{tag: "cmap", data: cmapData},
		{tag: "glyf", data: glyfBuf.Bytes()},
		{tag: "head", data: headData},
		{tag: "hhea", data: hheaData},
		{tag: "hmtx", data: hmtxBuf.Bytes()},
		{tag: "loca", data: locaBuf.Bytes()},
		{tag: "maxp", data: maxpData},
		{tag: "name", data: nameData},
		{tag: "post", data: postData},
	}
	sort.Slice(tables, func(i, j int) bool { return tables[i].tag < tables[j].tag })

	numTables := uint16(len(tables))
	searchRange := uint16(1)
	entrySelector := uint16(0)
	for searchRange*2 <= numTables {
		searchRange *= 2
		entrySelector++
	}
	searchRange *= 16
	rangeShift := numTables*16 - searchRange

	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00010000))
	_ = binary.Write(&out, binary.BigEndian, numTables)
	_ = binary.Write(&out, binary.BigEndian, searchRange)
	_ = binary.Write(&out, binary.BigEndian, entrySelector)
	_ = binary.Write(&out, binary.BigEndian, rangeShift)

	offset := uint32(12 + int(numTables)*16)
	headOffset := uint32(0)
	for _, tb := range tables {
		out.WriteString(tb.tag)
		_ = binary.Write(&out, binary.BigEndian, ttfChecksum(tb.data))
		_ = binary.Write(&out, binary.BigEndian, offset)
		_ = binary.Write(&out, binary.BigEndian, uint32(len(tb.data)))
		if tb.tag == "head" {
			headOffset = offset
		}
		padded := uint32((len(tb.data) + 3) &^ 3)
		offset += padded
	}
	for _, tb := range tables {
		out.Write(tb.data)
		for out.Len()%4 != 0 {
			out.WriteByte(0)
		}
	}

	raw := out.Bytes()
	adj := uint32(0xB1B0AFBA) - ttfChecksum(raw)
	binary.BigEndian.PutUint32(raw[headOffset+8:headOffset+12], adj)
	return raw
}

func encodeSimpleGlyph(boxes []rectBox) []byte {
	var minX, minY, maxX, maxY int16
	for i, b := range boxes {
		if i == 0 || b.x0 < minX {
			minX = b.x0
		}
		if i == 0 || b.y0 < minY {
			minY = b.y0
		}
		if i == 0 || b.x1 > maxX {
			maxX = b.x1
		}
		if i == 0 || b.y1 > maxY {
			maxY = b.y1
		}
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, int16(len(boxes)))
	_ = binary.Write(&buf, binary.BigEndian, minX)
	_ = binary.Write(&buf, binary.BigEndian, minY)
	_ = binary.Write(&buf, binary.BigEndian, maxX)
	_ = binary.Write(&buf, binary.BigEndian, maxY)

	// endPtsOfContours
	for i := range boxes {
		_ = binary.Write(&buf, binary.BigEndian, uint16(i*4+3))
	}
	// instructionLength = 0
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))

	// All points on-curve with 16-bit signed relative deltas (flag = 0x01).
	nPts := len(boxes) * 4
	for i := 0; i < nPts; i++ {
		buf.WriteByte(0x01)
	}
	// TrueType clockwise outer contours: (x0,y0)->(x0,y1)->(x1,y1)->(x1,y0)
	var xs, ys []int16
	for _, b := range boxes {
		xs = append(xs, b.x0, b.x0, b.x1, b.x1)
		ys = append(ys, b.y0, b.y1, b.y1, b.y0)
	}
	var prev int16
	for _, x := range xs {
		_ = binary.Write(&buf, binary.BigEndian, x-prev)
		prev = x
	}
	prev = 0
	for _, y := range ys {
		_ = binary.Write(&buf, binary.BigEndian, y-prev)
		prev = y
	}
	return buf.Bytes()
}

func buildCmapFormat12(runes []rune) []byte {
	type group struct {
		startChar uint32
		endChar   uint32
		startGID  uint32
	}
	var groups []group
	for i, r := range runes {
		gid := uint32(i + 1)
		ch := uint32(r)
		if len(groups) > 0 {
			last := &groups[len(groups)-1]
			if ch == last.endChar+1 && gid == last.startGID+(ch-last.startChar) {
				last.endChar = ch
				continue
			}
		}
		groups = append(groups, group{startChar: ch, endChar: ch, startGID: gid})
	}

	subLen := uint32(16 + len(groups)*12)
	var buf bytes.Buffer
	// cmap header: version=0, numTables=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	// encoding record: platformID=3 (Windows), encodingID=10 (UCS-4), offset=12
	_ = binary.Write(&buf, binary.BigEndian, uint16(3))
	_ = binary.Write(&buf, binary.BigEndian, uint16(10))
	_ = binary.Write(&buf, binary.BigEndian, uint32(12))
	// format 12 subtable
	_ = binary.Write(&buf, binary.BigEndian, uint16(12))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, subLen)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(groups)))
	for _, g := range groups {
		_ = binary.Write(&buf, binary.BigEndian, g.startChar)
		_ = binary.Write(&buf, binary.BigEndian, g.endChar)
		_ = binary.Write(&buf, binary.BigEndian, g.startGID)
	}
	return buf.Bytes()
}

func buildNameTable(family string) []byte {
	utf16 := make([]byte, 0, len(family)*2)
	for _, r := range family {
		utf16 = append(utf16, byte(r>>8), byte(r))
	}
	// 2 records: nameID=1 (Family) and nameID=4 (Full name)
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))  // format
	_ = binary.Write(&buf, binary.BigEndian, uint16(2))  // count
	_ = binary.Write(&buf, binary.BigEndian, uint16(30)) // stringOffset = 6 + 2*12
	for _, nameID := range []uint16{1, 4} {
		_ = binary.Write(&buf, binary.BigEndian, uint16(3))          // platform Windows
		_ = binary.Write(&buf, binary.BigEndian, uint16(1))          // Unicode BMP
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x0409))     // en-US
		_ = binary.Write(&buf, binary.BigEndian, nameID)             // nameID
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(utf16))) // length
		_ = binary.Write(&buf, binary.BigEndian, uint16(0))          // offset
	}
	buf.Write(utf16)
	return buf.Bytes()
}

func ttfChecksum(data []byte) uint32 {
	var sum uint32
	n := len(data)
	for i := 0; i < n; i += 4 {
		var w uint32
		for j := 0; j < 4; j++ {
			w <<= 8
			if i+j < n {
				w |= uint32(data[i+j])
			}
		}
		sum += w
	}
	return sum
}
