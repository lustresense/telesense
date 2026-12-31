//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const manifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.0.1.0" processorArchitecture="amd64" name="Lustresense.TeleSense" type="win32"/>
  <description>TeleSense by Lustresense</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
    </windowsSettings>
  </application>
</assembly>
`

type pt struct{ x, y float64 }

func cubic(p0, p1, p2, p3 pt, steps int) []pt {
	out := make([]pt, 0, steps)
	for i := 1; i <= steps; i++ {
		t := float64(i) / float64(steps)
		u := 1 - t
		x := u*u*u*p0.x + 3*u*u*t*p1.x + 3*u*t*t*p2.x + t*t*t*p3.x
		y := u*u*u*p0.y + 3*u*u*t*p1.y + 3*u*t*t*p2.y + t*t*t*p3.y
		out = append(out, pt{x, y})
	}
	return out
}

func pointInPoly(p pt, poly []pt) bool {
	inside := false
	n := len(poly)
	j := n - 1
	for i := 0; i < n; i++ {
		pi, pj := poly[i], poly[j]
		if (pi.y > p.y) != (pj.y > p.y) {
			xint := (pj.x-pi.x)*(p.y-pi.y)/(pj.y-pi.y) + pi.x
			if p.x < xint {
				inside = !inside
			}
		}
		j = i
	}
	return inside
}

func buildLogoPolys() []struct {
	poly  []pt
	alpha float64
} {
	var plane []pt
	plane = append(plane, pt{56, 10})
	plane = append(plane, cubic(pt{56, 10}, pt{42, 17}, pt{24, 23}, pt{11, 25}, 24)...)
	plane = append(plane, cubic(pt{11, 25}, pt{16, 30}, pt{22, 33}, pt{27, 33}, 16)...)
	plane = append(plane, pt{52, 15})
	plane = append(plane, pt{31, 37})
	plane = append(plane, cubic(pt{31, 37}, pt{31, 44}, pt{35, 51}, pt{42, 56}, 16)...)
	plane = append(plane, cubic(pt{42, 56}, pt{44, 43}, pt{49, 26}, pt{56, 10}, 24)...)

	makeWush := func(a, c1, c2, b, c3, c4, d pt) []pt {
		var p []pt
		p = append(p, a)
		p = append(p, cubic(a, c1, c2, b, 16)...)
		p = append(p, cubic(b, c3, c4, d, 16)...)
		return p
	}

	w1 := makeWush(pt{15, 33}, pt{11, 36}, pt{7, 38}, pt{4, 38.8}, pt{8.5, 39.2}, pt{13, 37.2}, pt{16.5, 34.4})
	w2 := makeWush(pt{23, 39}, pt{17, 45}, pt{11.5, 48.5}, pt{6, 49.8}, pt{12.5, 50.8}, pt{19, 47.5}, pt{24.5, 41.5})
	w3 := makeWush(pt{28, 45}, pt{22, 51}, pt{16, 54.8}, pt{10, 56.2}, pt{17, 57.2}, pt{23.8, 53.8}, pt{29.5, 47.5})
	w4 := makeWush(pt{34, 52}, pt{30, 55.8}, pt{26, 58.2}, pt{22.5, 59.2}, pt{27.2, 59.8}, pt{31.8, 57.5}, pt{35.5, 53.8})

	return []struct {
		poly  []pt
		alpha float64
	}{
		{plane, 1.0},
		{w1, 0.78},
		{w2, 0.95},
		{w3, 0.88},
		{w4, 0.74},
	}
}

func roundedRectSDF(x, y, half, radius float64) float64 {
	qx := math.Abs(x) - (half - radius)
	qy := math.Abs(y) - (half - radius)
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - radius
}

func renderIconPNG(size int) ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	shapes := buildLogoPolys()
	const ss = 4
	half := float64(size) * 0.46
	rad := float64(size) * 0.22
	borderW := math.Max(1.0, float64(size)*0.025)
	center := float64(size) * 0.5
	logoScale := (float64(size) * 0.74) / 64.0
	logoOff := (float64(size) - 64.0*logoScale) * 0.5

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					fx := float64(px) + (float64(sx)+0.5)/float64(ss)
					fy := float64(py) + (float64(sy)+0.5)/float64(ss)
					d := roundedRectSDF(fx-center, fy-center, half, rad)
					if d > 0 {
						continue
					}
					r, g, b, a := 17.0, 20.0, 26.0, 1.0
					if d > -borderW {
						r, g, b = 46.0, 54.0, 70.0
					}
					lx := (fx - logoOff) / logoScale
					ly := (fy - logoOff) / logoScale
					if lx >= 0 && lx <= 64 && ly >= 0 && ly <= 64 {
						lp := pt{lx, ly}
						for _, sh := range shapes {
							if pointInPoly(lp, sh.poly) {
								r = r*(1-sh.alpha) + 255.0*sh.alpha
								g = g*(1-sh.alpha) + 255.0*sh.alpha
								b = b*(1-sh.alpha) + 255.0*sh.alpha
								break
							}
						}
					}
					rSum += r * a
					gSum += g * a
					bSum += b * a
					aSum += a
				}
			}
			n := float64(ss * ss)
			cov := aSum / n
			if cov <= 0 {
				img.SetNRGBA(px, py, color.NRGBA{0, 0, 0, 0})
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: uint8(math.Round(rSum / aSum)),
				G: uint8(math.Round(gSum / aSum)),
				B: uint8(math.Round(bSum / aSum)),
				A: uint8(math.Round(cov * 255.0)),
			})
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type resItem struct {
	resType uint32
	resID   uint32
	data    []byte
}

func buildGroupIcon(sizes []int, pngs [][]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	for i, sz := range sizes {
		w := uint8(sz)
		if sz >= 256 {
			w = 0
		}
		buf.WriteByte(w)
		buf.WriteByte(w)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))
	}
	return buf.Bytes()
}

func buildCOFFSyso(items []resItem) []byte {
	type typeGroup struct {
		typ   uint32
		items []resItem
	}
	var groups []typeGroup
	for _, it := range items {
		if len(groups) == 0 || groups[len(groups)-1].typ != it.resType {
			groups = append(groups, typeGroup{typ: it.resType})
		}
		groups[len(groups)-1].items = append(groups[len(groups)-1].items, it)
	}

	rootSize := uint32(16 + 8*len(groups))
	typeDirOffsets := make([]uint32, len(groups))
	cur := rootSize
	for gi, g := range groups {
		typeDirOffsets[gi] = cur
		cur += uint32(16 + 8*len(g.items))
	}
	langDirOffsets := make([]uint32, len(items))
	for i := range items {
		langDirOffsets[i] = cur
		cur += 24
	}
	dataEntryOffsets := make([]uint32, len(items))
	for i := range items {
		dataEntryOffsets[i] = cur
		cur += 16
	}
	payloadOffsets := make([]uint32, len(items))
	for i, it := range items {
		for cur%4 != 0 {
			cur++
		}
		payloadOffsets[i] = cur
		cur += uint32(len(it.data))
	}
	for cur%4 != 0 {
		cur++
	}
	rsrcSize := cur

	var rsrc bytes.Buffer
	writeDirHeader := func(numIDs uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, numIDs)
	}
	writeDirEntry := func(id, offset uint32, isSubdir bool) {
		if isSubdir {
			offset |= 0x80000000
		}
		_ = binary.Write(&rsrc, binary.LittleEndian, id)
		_ = binary.Write(&rsrc, binary.LittleEndian, offset)
	}

	writeDirHeader(uint16(len(groups)))
	for gi, g := range groups {
		writeDirEntry(g.typ, typeDirOffsets[gi], true)
	}
	itemIdx := 0
	for _, g := range groups {
		writeDirHeader(uint16(len(g.items)))
		for _, it := range g.items {
			writeDirEntry(it.resID, langDirOffsets[itemIdx], true)
			itemIdx++
		}
	}
	for i := range items {
		writeDirHeader(1)
		writeDirEntry(0x0409, dataEntryOffsets[i], false)
	}
	relocOffsets := make([]uint32, len(items))
	for i, it := range items {
		relocOffsets[i] = uint32(rsrc.Len())
		_ = binary.Write(&rsrc, binary.LittleEndian, payloadOffsets[i])
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(it.data)))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))
	}
	for i, it := range items {
		for uint32(rsrc.Len()) < payloadOffsets[i] {
			rsrc.WriteByte(0)
		}
		rsrc.Write(it.data)
	}
	for uint32(rsrc.Len()) < rsrcSize {
		rsrc.WriteByte(0)
	}

	const (
		coffHdrSize = 20
		secHdrSize  = 40
		relocSize   = 10
	)
	rawDataPtr := uint32(coffHdrSize + secHdrSize)
	relocPtr := rawDataPtr + rsrcSize
	symTablePtr := relocPtr + uint32(len(relocOffsets)*relocSize)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, symTablePtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))

	secName := [8]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0}
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, rsrcSize)
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocOffsets)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))

	out.Write(rsrc.Bytes())

	for _, off := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, off)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint16(3))
	}

	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, int16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteByte(3)
	out.WriteByte(0)

	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	return out.Bytes()
}

func main() {
	sizes := []int{16, 32, 48, 256}
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		b, err := renderIconPNG(sz)
		if err != nil {
			panic(err)
		}
		pngs[i] = b
	}

	var items []resItem
	for i, b := range pngs {
		items = append(items, resItem{resType: 3, resID: uint32(i + 1), data: b})
	}
	items = append(items, resItem{resType: 14, resID: 1, data: buildGroupIcon(sizes, pngs)})
	items = append(items, resItem{resType: 24, resID: 1, data: []byte(manifestXML)})

	syso := buildCOFFSyso(items)

	targets := []string{
		filepath.Join("cmd", "telesense-setup", "resource_windows_amd64.syso"),
		filepath.Join("cmd", "telesense-app", "resource_windows_amd64.syso"),
		filepath.Join("cmd", "telesense", "resource_windows_amd64.syso"),
	}
	for _, dst := range targets {
		if err := os.WriteFile(dst, syso, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("wrote %s (%d bytes)\n", dst, len(syso))
	}
}
