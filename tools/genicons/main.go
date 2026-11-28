// tools/genicons —— 生成 Tauri 打包所需的图标资源（纯标准库，无第三方依赖）。
//
// 为什么要有这个工具：仓库里只有 src-tauri/tauri.conf.json 引用了 icons/*，
// 但图标文件从未入仓，导致 CI 的 build-tauri 五个平台全部失败（include_bytes!
// 与 generate_context! 都找不到 icons/32x32.png）。图标属于构建产物里"必须存在
// 但没人手工画"的那一类，于是用代码画：可复现、可改、不依赖设计软件。
//
// 用法：go run ./tools/genicons -out src-tauri/icons
//
// 产物：
//
//	icon.png            1024×1024 主图标
//	32x32.png / 128x128.png / 128x128@2x.png
//	icon.ico            Windows 多尺寸（16/32/48/64/128/256）
//	icon.icns           macOS 多尺寸（16/32/128/256/512/1024）
//	tray-green.png     托盘"正常"态（绿）
//	tray-yellow.png    托盘"降级"态（黄）
//	tray-red.png       托盘"拦截"态（红）
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const ss = 4 // 超采样倍数

func main() {
	out := flag.String("out", "src-tauri/icons", "图标输出目录")
	flag.Parse()
	if err := os.MkdirAll(*out, 0755); err != nil {
		panic(err)
	}

	master := renderIcon(1024)

	write := func(name string, img image.Image) {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			panic(err)
		}
		path := filepath.Join(*out, name)
		if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
			panic(err)
		}
		fmt.Printf("  %-18s %d bytes (%dx%d)\n", name, buf.Len(), img.Bounds().Dx(), img.Bounds().Dy())
	}

	fmt.Println("== 主图标 ==")
	write("icon.png", master)
	write("32x32.png", resize(master, 32))
	write("128x128.png", resize(master, 128))
	write("128x128@2x.png", resize(master, 256))

	fmt.Println("== Windows ICO ==")
	if err := os.WriteFile(filepath.Join(*out, "icon.ico"), buildICO(master), 0644); err != nil {
		panic(err)
	}
	fmt.Println("  icon.ico")

	fmt.Println("== macOS ICNS ==")
	if err := os.WriteFile(filepath.Join(*out, "icon.icns"), buildICNS(master), 0644); err != nil {
		panic(err)
	}
	fmt.Println("  icon.icns")

	fmt.Println("== 托盘图标 ==")
	write("tray-green.png", renderTray(32, color.NRGBA{0x2e, 0xc4, 0x8a, 0xff}))
	write("tray-yellow.png", renderTray(32, color.NRGBA{0xf2, 0xb3, 0x3d, 0xff}))
	write("tray-red.png", renderTray(32, color.NRGBA{0xe5, 0x48, 0x4f, 0xff}))
}

// ── 主图标：深蓝圆角底 + 青色盾牌 + 白色 T ───────────────────────────

func renderIcon(size int) image.Image {
	bg := color.NRGBA{0x0b, 0x12, 0x24, 0xff}
	bgTop := color.NRGBA{0x16, 0x25, 0x44, 0xff}
	shield := color.NRGBA{0x35, 0xd0, 0xc8, 0xff}
	shieldDark := color.NRGBA{0x1f, 0x8f, 0x9a, 0xff}
	white := color.NRGBA{0xf5, 0xfa, 0xff, 0xff}

	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	s := float64(size) / float64(ss)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var accR, accG, accB, accA float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					fx := (float64(x)/float64(ss) + (float64(sx)+0.5)/float64(ss)) / s
					fy := (float64(y)/float64(ss) + (float64(sy)+0.5)/float64(ss)) / s
					c := sampleIcon(fx, fy, bg, bgTop, shield, shieldDark, white)
					accR += float64(c.R)
					accG += float64(c.G)
					accB += float64(c.B)
					accA += float64(c.A)
				}
			}
			n := float64(ss * ss)
			img.SetNRGBA(x, y, color.NRGBA{
				uint8(accR / n), uint8(accG / n), uint8(accB / n), uint8(accA / n),
			})
		}
	}
	return img
}

// sampleIcon 在归一化坐标 (fx,fy)∈[0,1] 上取色；先背景圆角、再盾牌、再字母。
func sampleIcon(fx, fy float64, bg, bgTop, shield, shieldDark, white color.NRGBA) color.NRGBA {
	// 圆角方底
	if !inRoundRect(fx, fy, 0.06, 0.06, 0.88, 0.88, 0.16) {
		return color.NRGBA{0, 0, 0, 0}
	}
	c := blend(bg, bgTop, fy)

	// 盾牌：上圆角矩形 + 下收尖
	if inShield(fx, fy) {
		// 竖向渐变 + 内侧高光
		c = blend(shieldDark, shield, clamp01((0.92-fy)/0.5))
		if !inShield(fx+0.02, fy+0.02) {
			c = shieldDark // 描边
		}
		// 白色 T：横杠 + 竖杠
		if (fy >= 0.32 && fy <= 0.42 && fx >= 0.33 && fx <= 0.67) ||
			(fx >= 0.455 && fx <= 0.545 && fy > 0.42 && fy <= 0.72) {
			c = white
		}
	}
	return c
}

func inRoundRect(fx, fy, x0, y0, x1, y1, r float64) bool {
	if fx < x0 || fx > x1 || fy < y0 || fy > y1 {
		return false
	}
	cx := clamp(fx, x0+r, x1-r)
	cy := clamp(fy, y0+r, y1-r)
	return math.Hypot(fx-cx, fy-cy) <= r
}

func inShield(fx, fy float64) bool {
	// 主体矩形段
	if fy >= 0.16 && fy <= 0.66 && fx >= 0.30 && fx <= 0.70 {
		return true
	}
	// 上部圆角
	if fy >= 0.16 && fy <= 0.30 {
		cx := clamp(fx, 0.38, 0.62)
		if math.Hypot(fx-cx, fy-0.30) <= 0.08 {
			return true
		}
	}
	// 下收尖：从 0.66 收到 0.85 的中点
	if fy > 0.66 && fy <= 0.85 {
		t := (fy - 0.66) / 0.19
		half := 0.20 * (1 - t*0.98)
		return math.Abs(fx-0.50) <= half
	}
	return false
}

// ── 托盘图标：实心圆 + 白色细环 ──────────────────────────────────

func renderTray(size int, tint color.NRGBA) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	ssz := float64(size) / float64(ss)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var accR, accG, accB, accA float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					fx := (float64(x) + (float64(sx)+0.5)/float64(ss)) / float64(size)
					fy := (float64(y) + (float64(sy)+0.5)/float64(ss)) / float64(size)
					d := math.Hypot(fx-0.5, fy-0.5)
					c := color.NRGBA{0, 0, 0, 0}
					switch {
					case d <= 0.46:
						c = tint
						if d >= 0.40 && d <= 0.435 {
							c = color.NRGBA{0xf2, 0xf7, 0xff, 0xff}
						}
						// 中间一个向上的小箭头，暗色，表示"在跑"
						if d <= 0.30 && inArrow(fx, fy) {
							c = color.NRGBA{0x10, 0x18, 0x28, 0xff}
						}
					case d <= 0.48:
						c = color.NRGBA{0x10, 0x18, 0x28, 0xff}
					}
					accR += float64(c.R)
					accG += float64(c.G)
					accB += float64(c.B)
					accA += float64(c.A)
				}
			}
			n := float64(ss * ss)
			img.SetNRGBA(x, y, color.NRGBA{uint8(accR / n), uint8(accG / n), uint8(accB / n), uint8(accA / n)})
		}
	}
	_ = ssz
	return img
}

func inArrow(fx, fy float64) bool {
	// 竖干 + 三角头
	if math.Abs(fx-0.5) <= 0.045 && fy >= 0.42 && fy <= 0.66 {
		return true
	}
	top := 0.34
	if fy >= top && fy <= 0.46 {
		half := 0.10 * (fy - top) / 0.12
		return math.Abs(fx-0.5) <= half
	}
	return false
}

// ── 缩放：区域平均（输入已是超采样结果，直接平均即可）──────────────

func resize(src image.Image, size int) image.Image {
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	ratio := float64(b.Dx()) / float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var r, g, bl, a, n float64
			y0 := int(float64(y) * ratio)
			x0 := int(float64(x) * ratio)
			step := ratio
			if step < 1 {
				step = 1
			}
			for sy := y0; float64(sy) < float64(y0)+ratio && sy < b.Dy(); sy++ {
				for sx := x0; float64(sx) < float64(x0)+ratio && sx < b.Dx(); sx++ {
					c := color.NRGBAModel.Convert(src.At(sx, sy)).(color.NRGBA)
					r += float64(c.R)
					g += float64(c.G)
					bl += float64(c.B)
					a += float64(c.A)
					n++
				}
			}
			if n == 0 {
				n = 1
			}
			dst.SetNRGBA(x, y, color.NRGBA{uint8(r / n), uint8(g / n), uint8(bl / n), uint8(a / n)})
		}
	}
	return dst
}

// ── ICO：PNG 压缩条目（Vista+ 支持）──────────────────────────────

func buildICO(master image.Image) []byte {
	sizes := []int{16, 32, 48, 64, 128, 256}
	var pngs [][]byte
	for _, s := range sizes {
		var buf bytes.Buffer
		_ = png.Encode(&buf, resize(master, s))
		pngs = append(pngs, buf.Bytes())
	}
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint16(0)) // reserved
	binary.Write(&out, binary.LittleEndian, uint16(1)) // type=icon
	binary.Write(&out, binary.LittleEndian, uint16(len(sizes)))

	offset := 6 + 16*len(sizes)
	for i, s := range sizes {
		w := byte(s)
		h := byte(s)
		if s >= 256 {
			w, h = 0, 0 // 0 表示 256
		}
		out.Write([]byte{w, h, 0, 0})
		binary.Write(&out, binary.LittleEndian, uint16(1))  // planes
		binary.Write(&out, binary.LittleEndian, uint16(32)) // bpp
		binary.Write(&out, binary.LittleEndian, uint32(len(pngs[i])))
		binary.Write(&out, binary.LittleEndian, uint32(offset))
		offset += len(pngs[i])
	}
	for _, p := range pngs {
		out.Write(p)
	}
	return out.Bytes()
}

// ── ICNS：PNG 块 ────────────────────────────────────────────────

func buildICNS(master image.Image) []byte {
	entries := []struct {
		typ  string
		size int
	}{
		{"icp4", 16}, {"icp5", 32}, {"ic07", 128}, {"ic08", 256}, {"ic09", 512}, {"ic10", 1024},
	}
	var body bytes.Buffer
	for _, e := range entries {
		var buf bytes.Buffer
		_ = png.Encode(&buf, resize(master, e.size))
		body.WriteString(e.typ)
		binary.Write(&body, binary.BigEndian, uint32(8+buf.Len()))
		body.Write(buf.Bytes())
	}
	var out bytes.Buffer
	out.WriteString("icns")
	binary.Write(&out, binary.BigEndian, uint32(8+body.Len()))
	out.Write(body.Bytes())
	return out.Bytes()
}

// ── 小工具 ─────────────────────────────────────────────────────

func blend(a, b color.NRGBA, t float64) color.NRGBA {
	t = clamp01(t)
	return color.NRGBA{
		uint8(float64(a.R)*(1-t) + float64(b.R)*t),
		uint8(float64(a.G)*(1-t) + float64(b.G)*t),
		uint8(float64(a.B)*(1-t) + float64(b.B)*t),
		uint8(float64(a.A)*(1-t) + float64(b.A)*t),
	}
}

func clamp01(v float64) float64 { return clamp(v, 0, 1) }

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
