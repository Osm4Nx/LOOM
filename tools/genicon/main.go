package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	inputPNGPath       = "assets/icon.png"
	outputICOPath      = "assets/loom.ico"
	outputEmbedICOPath = "internal/installer/loom.ico"
	outputSYSO         = "cmd/loom/rsrc_windows_amd64.syso"

	defaultVersion = "1.1.5"
)

var iconSizes = []int{16, 24, 32, 48, 64, 96, 128, 256}

type iconImage struct {
	size  int
	isPNG bool
	data  []byte
}

func main() {
	verFlag := flag.String("version", defaultVersion, "Uygulama surumu (or. 1.1.0 veya 1.1.0.0)")
	flag.Parse()

	maj, min, pat, bld, err := parseVersion(*verFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genicon gecersiz surum: %v\n", err)
		os.Exit(1)
	}
	if err := run(maj, min, pat, bld); err != nil {
		fmt.Fprintf(os.Stderr, "genicon hata: %v\n", err)
		os.Exit(1)
	}
}

func parseVersion(raw string) (uint16, uint16, uint16, uint16, error) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(raw, "v"), "V"))
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return 0, 0, 0, 0, fmt.Errorf("expected X.Y.Z[.W], got %q", raw)
	}
	var nums [4]uint16
	for i, p := range parts {
		val, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return 0, 0, 0, 0, fmt.Errorf("invalid version component %q: %w", p, err)
		}
		nums[i] = uint16(val)
	}
	return nums[0], nums[1], nums[2], nums[3], nil
}

func run(verMajor, verMinor, verPatch, verBuild uint16) error {
	f, err := os.Open(inputPNGPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", inputPNGPath, err)
	}
	defer f.Close()

	srcImg, err := png.Decode(f)
	if err != nil {
		return fmt.Errorf("decode %s: %w", inputPNGPath, err)
	}

	square := toSquareNRGBA(srcImg)
	entries := make([]iconImage, 0, len(iconSizes))

	for _, sz := range iconSizes {
		resized := resizeCatmullRom(square, sz, sz)
		if sz == 256 {
			var buf bytes.Buffer
			enc := png.Encoder{CompressionLevel: png.BestCompression}
			if err := enc.Encode(&buf, resized); err != nil {
				return fmt.Errorf("encode 256px png: %w", err)
			}
			entries = append(entries, iconImage{size: sz, isPNG: true, data: buf.Bytes()})
		} else {
			dib := encodeDIB(resized)
			entries = append(entries, iconImage{size: sz, isPNG: false, data: dib})
		}
	}

	icoBytes := buildICO(entries)
	if err := writeFileAtomic(outputICOPath, icoBytes); err != nil {
		return fmt.Errorf("write %s: %w", outputICOPath, err)
	}
	if err := writeFileAtomic(outputEmbedICOPath, icoBytes); err != nil {
		return fmt.Errorf("write %s: %w", outputEmbedICOPath, err)
	}

	verBytes := buildVersionInfo(verMajor, verMinor, verPatch, verBuild)
	sysoBytes := buildAMD64ResourceSYSO(entries, verBytes)
	if err := writeFileAtomic(outputSYSO, sysoBytes); err != nil {
		return fmt.Errorf("write %s: %w", outputSYSO, err)
	}

	fmt.Printf("Uretildi: %s, %s (%d bayt) ve %s (%d bayt)\n",
		outputICOPath, outputEmbedICOPath, len(icoBytes), outputSYSO, len(sysoBytes))
	return nil
}

func toSquareNRGBA(src image.Image) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	side := max(w, h)
	dst := image.NewNRGBA(image.Rect(0, 0, side, side))
	offX := (side - w) / 2
	offY := (side - h) / 2
	draw.Draw(dst, image.Rect(offX, offY, offX+w, offY+h), src, b.Min, draw.Src)
	return dst
}

// resizeCatmullRom performs 2-pass separable Catmull-Rom resampling in premultiplied RGBA space
// with support scaled during downsampling to prevent aliasing.
func resizeCatmullRom(src *image.NRGBA, dstW, dstH int) *image.NRGBA {
	srcW := src.Bounds().Dx()
	srcH := src.Bounds().Dy()
	if srcW == dstW && srcH == dstH {
		out := image.NewNRGBA(image.Rect(0, 0, dstW, dstH))
		copy(out.Pix, src.Pix)
		return out
	}

	// Horizontal pass into float64 premultiplied buffer [y][x][4].
	tmp := make([]float64, dstW*srcH*4)
	scaleX := math.Max(1.0, float64(srcW)/float64(dstW))
	radiusX := 2.0 * scaleX

	for x := range dstW {
		center := (float64(x)+0.5)*float64(srcW)/float64(dstW) - 0.5
		left := max(0, int(math.Floor(center-radiusX)))
		right := min(srcW-1, int(math.Ceil(center+radiusX)))

		weights := make([]float64, right-left+1)
		var sum float64
		for i := left; i <= right; i++ {
			w := catmullRom((float64(i) - center) / scaleX)
			weights[i-left] = w
			sum += w
		}
		if sum != 0 {
			for i := range weights {
				weights[i] /= sum
			}
		}

		for y := range srcH {
			var r, g, b, a float64
			rowOff := y * src.Stride
			for i := left; i <= right; i++ {
				w := weights[i-left]
				p := rowOff + i*4
				sa := float64(src.Pix[p+3]) / 255.0
				r += float64(src.Pix[p+0]) * sa * w
				g += float64(src.Pix[p+1]) * sa * w
				b += float64(src.Pix[p+2]) * sa * w
				a += float64(src.Pix[p+3]) * w
			}
			outOff := (y*dstW + x) * 4
			tmp[outOff+0] = r
			tmp[outOff+1] = g
			tmp[outOff+2] = b
			tmp[outOff+3] = a
		}
	}

	// Vertical pass.
	dst := image.NewNRGBA(image.Rect(0, 0, dstW, dstH))
	scaleY := math.Max(1.0, float64(srcH)/float64(dstH))
	radiusY := 2.0 * scaleY

	for y := range dstH {
		center := (float64(y)+0.5)*float64(srcH)/float64(dstH) - 0.5
		top := max(0, int(math.Floor(center-radiusY)))
		bottom := min(srcH-1, int(math.Ceil(center+radiusY)))

		weights := make([]float64, bottom-top+1)
		var sum float64
		for j := top; j <= bottom; j++ {
			w := catmullRom((float64(j) - center) / scaleY)
			weights[j-top] = w
			sum += w
		}
		if sum != 0 {
			for j := range weights {
				weights[j] /= sum
			}
		}

		for x := range dstW {
			var r, g, b, a float64
			for j := top; j <= bottom; j++ {
				w := weights[j-top]
				p := (j*dstW + x) * 4
				r += tmp[p+0] * w
				g += tmp[p+1] * w
				b += tmp[p+2] * w
				a += tmp[p+3] * w
			}

			a = clamp255(a)
			var ur, ug, ub float64
			if a > 0.5 {
				invA := 255.0 / a
				ur = clamp255(r * invA)
				ug = clamp255(g * invA)
				ub = clamp255(b * invA)
			}

			off := y*dst.Stride + x*4
			dst.Pix[off+0] = uint8(math.Round(ur))
			dst.Pix[off+1] = uint8(math.Round(ug))
			dst.Pix[off+2] = uint8(math.Round(ub))
			dst.Pix[off+3] = uint8(math.Round(a))
		}
	}

	return dst
}

func catmullRom(x float64) float64 {
	x = math.Abs(x)
	if x < 1.0 {
		return 0.5 * (2.0 + x*x*(-5.0+3.0*x))
	}
	if x < 2.0 {
		return 0.5 * (4.0 + x*(-8.0+x*(5.0-x)))
	}
	return 0.0
}

func clamp255(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return v
}

// encodeDIB encodes img as a 32-bit BGRA ICO DIB (BITMAPINFOHEADER + XOR + 1bpp AND mask).
func encodeDIB(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()

	xorRowBytes := w * 4
	andRowBytes := ((w + 31) / 32) * 4

	totalLen := 40 + xorRowBytes*h + andRowBytes*h
	buf := make([]byte, totalLen)

	// BITMAPINFOHEADER (40 bytes)
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(w))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(h*2)) // XOR + AND combined height
	binary.LittleEndian.PutUint16(buf[12:14], 1)           // planes
	binary.LittleEndian.PutUint16(buf[14:16], 32)          // bpp
	binary.LittleEndian.PutUint32(buf[16:20], 0)           // BI_RGB
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorRowBytes*h+andRowBytes*h))

	xorOff := 40
	andOff := xorOff + xorRowBytes*h

	// Bottom-up pixel rows
	for y := range h {
		srcY := h - 1 - y
		for x := range w {
			p := img.NRGBAAt(x, srcY)
			dstP := xorOff + y*xorRowBytes + x*4
			buf[dstP+0] = p.B
			buf[dstP+1] = p.G
			buf[dstP+2] = p.R
			buf[dstP+3] = p.A

			if p.A == 0 {
				byteIdx := andOff + y*andRowBytes + (x / 8)
				bitMask := byte(0x80 >> uint(x%8))
				buf[byteIdx] |= bitMask
			}
		}
	}

	return buf
}

func buildICO(entries []iconImage) []byte {
	var out bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // Type 1 = ICO
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(entries)))

	offset := uint32(6 + 16*len(entries))
	for _, e := range entries {
		dim := byte(e.size)
		if e.size >= 256 {
			dim = 0
		}
		out.WriteByte(dim)                                               // bWidth
		out.WriteByte(dim)                                               // bHeight
		out.WriteByte(0)                                                 // bColorCount
		out.WriteByte(0)                                                 // bReserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))           // wPlanes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))          // wBitCount
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(e.data))) // dwBytesInRes
		_ = binary.Write(&out, binary.LittleEndian, offset)              // dwImageOffset
		offset += uint32(len(e.data))
	}

	for _, e := range entries {
		out.Write(e.data)
	}
	return out.Bytes()
}

// buildVersionInfo encodes a Windows RT_VERSION (VS_VERSION_INFO) resource payload.
func buildVersionInfo(major, minor, patch, build uint16) []byte {
	verStr := fmt.Sprintf("%d.%d.%d.%d", major, minor, patch, build)

	strEntries := []struct {
		k string
		v string
	}{
		{"FileDescription", "Loom"},
		{"FileVersion", verStr},
		{"InternalName", "loom.exe"},
		{"OriginalFilename", "loom.exe"},
		{"ProductName", "Loom"},
		{"ProductVersion", verStr},
	}

	stringChildren := make([][]byte, 0, len(strEntries))
	for _, kv := range strEntries {
		valWords, valBytes := encodeUTF16NUL(kv.v)
		stringChildren = append(stringChildren, buildVersionBlock(kv.k, 1, uint16(valWords), valBytes))
	}
	stringTable := buildVersionBlock("040904B0", 1, 0, nil, stringChildren...)
	stringFileInfo := buildVersionBlock("StringFileInfo", 1, 0, nil, stringTable)

	var trans bytes.Buffer
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x0409))
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x04B0))
	varEntry := buildVersionBlock("Translation", 0, uint16(trans.Len()), trans.Bytes())
	varFileInfo := buildVersionBlock("VarFileInfo", 1, 0, nil, varEntry)

	// VS_FIXEDFILEINFO (52 bytes)
	var fixed bytes.Buffer
	verMS := (uint32(major) << 16) | uint32(minor)
	verLS := (uint32(patch) << 16) | uint32(build)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, verMS)              // dwFileVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, verLS)              // dwFileVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, verMS)              // dwProductVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, verLS)              // dwProductVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F)) // dwFileFlagsMask
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileFlags
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004)) // dwFileOS (VOS_NT_WINDOWS32)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001)) // dwFileType (VFT_APP)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileSubtype
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateLS

	return buildVersionBlock("VS_VERSION_INFO", 0, uint16(fixed.Len()), fixed.Bytes(), stringFileInfo, varFileInfo)
}

func buildVersionBlock(key string, wType uint16, wValueLength uint16, value []byte, children ...[]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // wLength placeholder
	_ = binary.Write(&buf, binary.LittleEndian, wValueLength)
	_ = binary.Write(&buf, binary.LittleEndian, wType)

	_, keyBytes := encodeUTF16NUL(key)
	buf.Write(keyBytes)
	padTo4(&buf)

	if len(value) > 0 {
		buf.Write(value)
		if len(children) > 0 {
			padTo4(&buf)
		}
	}

	for i, child := range children {
		if i > 0 {
			padTo4(&buf)
		}
		buf.Write(child)
	}

	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func encodeUTF16NUL(s string) (words int, b []byte) {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b = make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return len(u), b
}

func padTo4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

// buildAMD64ResourceSYSO generates a valid Windows AMD64 COFF object file (.syso)
// containing RT_ICON (3) entries 1..N, RT_GROUP_ICON (14) entry 1, and RT_VERSION (16) entry 1.
func buildAMD64ResourceSYSO(entries []iconImage, versionData []byte) []byte {
	const (
		machineAMD64       uint16 = 0x8664
		rtIcon             uint32 = 3
		rtGroupIcon        uint32 = 14
		rtVersion          uint32 = 16
		langENUS           uint32 = 0x0409
		relocAddr32NB      uint16 = 0x0003
		scnInitializedData uint32 = 0x40000040
		symClassStatic     uint8  = 3
	)

	// Build RT_GROUP_ICON payload (6B header + 14B per GRPICONDIRENTRY).
	var grpBuf bytes.Buffer
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(len(entries)))
	for i, e := range entries {
		dim := byte(e.size)
		if e.size >= 256 {
			dim = 0
		}
		grpBuf.WriteByte(dim)
		grpBuf.WriteByte(dim)
		grpBuf.WriteByte(0)
		grpBuf.WriteByte(0)
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint32(len(e.data)))
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(i+1)) // nID matches RT_ICON ID
	}
	grpData := grpBuf.Bytes()

	nIcons := len(entries)
	const dirSize = 16
	const entrySize = 8
	const dataEntrySize = 16

	// Level 1: Root (3 types: RT_ICON=3, RT_GROUP_ICON=14, RT_VERSION=16)
	rootOff := 0
	iconTypeDirOff := rootOff + dirSize + 3*entrySize
	groupTypeDirOff := iconTypeDirOff + dirSize + nIcons*entrySize
	verTypeDirOff := groupTypeDirOff + dirSize + 1*entrySize

	// Level 3: Language directories
	iconLangDirOff := verTypeDirOff + dirSize + 1*entrySize
	groupLangDirOff := iconLangDirOff + nIcons*(dirSize+entrySize)
	verLangDirOff := groupLangDirOff + dirSize + entrySize

	// Leaf IMAGE_RESOURCE_DATA_ENTRY records
	iconDataEntryOff := verLangDirOff + dirSize + entrySize
	groupDataEntryOff := iconDataEntryOff + nIcons*dataEntrySize
	verDataEntryOff := groupDataEntryOff + dataEntrySize
	blobsStartOff := verDataEntryOff + dataEntrySize

	// Pre-compute aligned blob offsets.
	iconBlobOffs := make([]uint32, nIcons)
	cursor := blobsStartOff
	for i, e := range entries {
		iconBlobOffs[i] = uint32(cursor)
		cursor += align4(len(e.data))
	}
	groupBlobOff := uint32(cursor)
	cursor += align4(len(grpData))
	verBlobOff := uint32(cursor)
	cursor += align4(len(versionData))
	rsrcSize := cursor

	rsrc := make([]byte, rsrcSize)

	writeDir := func(off int, numIDs uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+14:off+16], numIDs)
	}
	writeDirEntry := func(off int, id uint32, targetOff int, isSubdir bool) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], id)
		val := uint32(targetOff)
		if isSubdir {
			val |= 0x80000000
		}
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], val)
	}
	writeDataEntry := func(off int, blobOff, size uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], blobOff)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], size)
	}

	// Level 1: Root directory (sorted ascending: 3, 14, 16)
	writeDir(rootOff, 3)
	writeDirEntry(rootOff+dirSize+0*entrySize, rtIcon, iconTypeDirOff, true)
	writeDirEntry(rootOff+dirSize+1*entrySize, rtGroupIcon, groupTypeDirOff, true)
	writeDirEntry(rootOff+dirSize+2*entrySize, rtVersion, verTypeDirOff, true)

	// Level 2: RT_ICON IDs (1..N)
	writeDir(iconTypeDirOff, uint16(nIcons))
	for i := range nIcons {
		langOff := iconLangDirOff + i*(dirSize+entrySize)
		writeDirEntry(iconTypeDirOff+dirSize+i*entrySize, uint32(i+1), langOff, true)
	}

	// Level 2: RT_GROUP_ICON ID (1)
	writeDir(groupTypeDirOff, 1)
	writeDirEntry(groupTypeDirOff+dirSize, 1, groupLangDirOff, true)

	// Level 2: RT_VERSION ID (1)
	writeDir(verTypeDirOff, 1)
	writeDirEntry(verTypeDirOff+dirSize, 1, verLangDirOff, true)

	// Level 3: Language directories -> IMAGE_RESOURCE_DATA_ENTRY
	relocOffsets := make([]uint32, 0, nIcons+2)
	for i, e := range entries {
		langOff := iconLangDirOff + i*(dirSize+entrySize)
		deOff := iconDataEntryOff + i*dataEntrySize
		writeDir(langOff, 1)
		writeDirEntry(langOff+dirSize, langENUS, deOff, false)
		writeDataEntry(deOff, iconBlobOffs[i], uint32(len(e.data)))
		copy(rsrc[iconBlobOffs[i]:], e.data)
		relocOffsets = append(relocOffsets, uint32(deOff))
	}

	writeDir(groupLangDirOff, 1)
	writeDirEntry(groupLangDirOff+dirSize, langENUS, groupDataEntryOff, false)
	writeDataEntry(groupDataEntryOff, groupBlobOff, uint32(len(grpData)))
	copy(rsrc[groupBlobOff:], grpData)
	relocOffsets = append(relocOffsets, uint32(groupDataEntryOff))

	writeDir(verLangDirOff, 1)
	writeDirEntry(verLangDirOff+dirSize, langENUS, verDataEntryOff, false)
	writeDataEntry(verDataEntryOff, verBlobOff, uint32(len(versionData)))
	copy(rsrc[verBlobOff:], versionData)
	relocOffsets = append(relocOffsets, uint32(verDataEntryOff))

	// Assemble COFF object file.
	const coffHeaderLen = 20
	const secHeaderLen = 40
	rawDataPtr := uint32(coffHeaderLen + secHeaderLen)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symTablePtr := relocPtr + uint32(len(relocOffsets)*10)

	var coff bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&coff, binary.LittleEndian, machineAMD64)
	_ = binary.Write(&coff, binary.LittleEndian, uint16(1))           // NumberOfSections
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))           // TimeDateStamp
	_ = binary.Write(&coff, binary.LittleEndian, symTablePtr)         // PointerToSymbolTable
	_ = binary.Write(&coff, binary.LittleEndian, uint32(1))           // NumberOfSymbols
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))           // SizeOfOptionalHeader
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))           // Characteristics

	// IMAGE_SECTION_HEADER (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))                 // VirtualSize
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))                 // VirtualAddress
	_ = binary.Write(&coff, binary.LittleEndian, uint32(len(rsrc)))         // SizeOfRawData
	_ = binary.Write(&coff, binary.LittleEndian, rawDataPtr)                // PointerToRawData
	_ = binary.Write(&coff, binary.LittleEndian, relocPtr)                  // PointerToRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))                 // PointerToLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint16(len(relocOffsets))) // NumberOfRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))                 // NumberOfLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, scnInitializedData)

	// Section raw data
	coff.Write(rsrc)

	// Relocations (10 bytes each)
	for _, ro := range relocOffsets {
		_ = binary.Write(&coff, binary.LittleEndian, ro)
		_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		_ = binary.Write(&coff, binary.LittleEndian, relocAddr32NB)
	}

	// Symbol table (18 bytes)
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&coff, binary.LittleEndian, uint16(1)) // SectionNumber (1-based)
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(symClassStatic)
	coff.WriteByte(0) // NumberOfAuxSymbols

	// String table size (4 bytes, empty)
	_ = binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes()
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
