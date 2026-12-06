// Command genicon renders the KeqVPN app icon: Android mipmaps and a Windows
// .ico. Pure stdlib; run by scripts/build-windows.sh and manually for Android.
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

func main() {
	androidDir := flag.String("android", "", "Android res directory (writes mipmap-*/ic_launcher.png)")
	icoPath := flag.String("ico", "", "Windows .ico output path")
	flag.Parse()

	if *androidDir != "" {
		for dpi, size := range map[string]int{"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192} {
			dir := filepath.Join(*androidDir, "mipmap-"+dpi)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fatal(err)
			}
			if err := writePNG(filepath.Join(dir, "ic_launcher.png"), render(size)); err != nil {
				fatal(err)
			}
		}
	}
	if *icoPath != "" {
		if err := writeICO(*icoPath, []int{16, 24, 32, 48, 64, 128, 256}); err != nil {
			fatal(err)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func writePNG(path string, img image.Image) error {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// render draws a blue rounded square with a white shield and keyhole.
func render(size int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	s := float64(size)
	bg := color.RGBA{0x0B, 0x3D, 0x91, 0xff}
	white := color.RGBA{0xff, 0xff, 0xff, 0xff}
	blue := color.RGBA{0x0B, 0x3D, 0x91, 0xff}

	r := s * 0.22
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx, fy := float64(x)+0.5, float64(y)+0.5
			cx := math.Min(math.Max(fx, r), s-r)
			cy := math.Min(math.Max(fy, r), s-r)
			if math.Hypot(fx-cx, fy-cy) <= r {
				img.Set(x, y, bg)
			}
		}
	}

	shield := [][2]float64{
		{s * .5, s * .16},
		{s * .79, s * .28},
		{s * .79, s * .52},
		{s * .72, s * .67},
		{s * .5, s * .84},
		{s * .28, s * .67},
		{s * .21, s * .52},
		{s * .21, s * .28},
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if inPoly(float64(x)+0.5, float64(y)+0.5, shield) {
				img.Set(x, y, white)
			}
		}
	}

	kx, ky, kr := s*.5, s*.46, s*.085
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx, fy := float64(x)+0.5, float64(y)+0.5
			circle := math.Hypot(fx-kx, fy-ky) <= kr
			slot := fx > kx-kr*0.55 && fx < kx+kr*0.55 && fy > ky && fy < s*.66
			if circle || slot {
				img.Set(x, y, blue)
			}
		}
	}
	return img
}

func inPoly(x, y float64, pts [][2]float64) bool {
	in := false
	j := len(pts) - 1
	for i := 0; i < len(pts); i++ {
		xi, yi := pts[i][0], pts[i][1]
		xj, yj := pts[j][0], pts[j][1]
		if (yi > y) != (yj > y) && x < (xj-xi)*(y-yi)/(yj-yi)+xi {
			in = !in
		}
		j = i
	}
	return in
}

// writeICO writes PNG-compressed icons (supported since Windows Vista).
func writeICO(path string, sizes []int) error {
	type entry struct {
		size int
		data []byte
	}
	entries := make([]entry, 0, len(sizes))
	for _, size := range sizes {
		var buf bytes.Buffer
		if err := png.Encode(&buf, render(size)); err != nil {
			return err
		}
		entries = append(entries, entry{size, buf.Bytes()})
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(entries)))
	offset := 6 + 16*len(entries)
	for _, e := range entries {
		w := byte(e.size)
		if e.size >= 256 {
			w = 0
		}
		out.Write([]byte{w, w, 0, 0})
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(e.data)))
		_ = binary.Write(&out, binary.LittleEndian, uint32(offset))
		offset += len(e.data)
	}
	for _, e := range entries {
		out.Write(e.data)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}
