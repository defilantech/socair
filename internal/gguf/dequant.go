package gguf

import (
	"encoding/binary"
	"fmt"
	"math"
)

// BlockLayout returns the element count per block and byte size per block for
// a ggml tensor type name (such as "Q4_K" or "F16"), and whether it is known.
func BlockLayout(dtype string) (blockElems, blockBytes int, ok bool) {
	for _, g := range ggmlTypes {
		if g.name == dtype {
			return int(g.block), int(g.size), true
		}
	}
	return 0, 0, false
}

// CanDequantize reports whether Dequantize supports the named ggml type.
func CanDequantize(dtype string) bool {
	switch dtype {
	case "F32", "F16", "BF16",
		"Q4_0", "Q4_1", "Q5_0", "Q5_1", "Q8_0",
		"Q2_K", "Q3_K", "Q4_K", "Q5_K", "Q6_K", "Q8_K",
		"IQ4_NL", "IQ4_XS", "MXFP4":
		return true
	}
	return false
}

// Dequantize decodes raw ggml tensor blocks of dtype into dst (float32).
// src must be an exact multiple of the type's block byte size, and len(dst)
// must equal the resulting number of elements.
//
// Formulas follow ggml's reference CPU dequantizers (ggml/src/ggml-quants.c
// and ggml/src/ggml-common.h).
func Dequantize(dtype string, dst []float32, src []byte) error {
	blockElems, blockBytes, ok := BlockLayout(dtype)
	if !ok || !CanDequantize(dtype) {
		return fmt.Errorf("gguf: dequantization of %q is not supported", dtype)
	}
	if len(src)%blockBytes != 0 {
		return fmt.Errorf("gguf: %s input length %d is not a multiple of block size %d", dtype, len(src), blockBytes)
	}
	nBlocks := len(src) / blockBytes
	needElems := nBlocks * blockElems
	if len(dst) != needElems {
		return fmt.Errorf("gguf: %s destination length %d does not match %d elements (%d blocks)", dtype, len(dst), needElems, nBlocks)
	}

	switch dtype {
	case "F32":
		for i := 0; i < nBlocks; i++ {
			dst[i] = math.Float32frombits(binary.LittleEndian.Uint32(src[i*4:]))
		}
	case "F16":
		for i := 0; i < nBlocks; i++ {
			dst[i] = F16ToF32(binary.LittleEndian.Uint16(src[i*2:]))
		}
	case "BF16":
		for i := 0; i < nBlocks; i++ {
			dst[i] = BF16ToF32(binary.LittleEndian.Uint16(src[i*2:]))
		}
	case "Q4_0":
		for b := 0; b < nBlocks; b++ {
			dequantQ4_0(dst[b*32:], src[b*18:])
		}
	case "Q4_1":
		for b := 0; b < nBlocks; b++ {
			dequantQ4_1(dst[b*32:], src[b*20:])
		}
	case "Q5_0":
		for b := 0; b < nBlocks; b++ {
			dequantQ5_0(dst[b*32:], src[b*22:])
		}
	case "Q5_1":
		for b := 0; b < nBlocks; b++ {
			dequantQ5_1(dst[b*32:], src[b*24:])
		}
	case "Q8_0":
		for b := 0; b < nBlocks; b++ {
			dequantQ8_0(dst[b*32:], src[b*34:])
		}
	case "Q2_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ2K(dst[b*256:], src[b*84:])
		}
	case "Q3_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ3K(dst[b*256:], src[b*110:])
		}
	case "Q4_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ4K(dst[b*256:], src[b*144:])
		}
	case "Q5_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ5K(dst[b*256:], src[b*176:])
		}
	case "Q6_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ6K(dst[b*256:], src[b*210:])
		}
	case "Q8_K":
		for b := 0; b < nBlocks; b++ {
			dequantQ8K(dst[b*256:], src[b*292:])
		}
	case "IQ4_NL":
		for b := 0; b < nBlocks; b++ {
			dequantIQ4NL(dst[b*32:], src[b*18:])
		}
	case "IQ4_XS":
		for b := 0; b < nBlocks; b++ {
			dequantIQ4XS(dst[b*256:], src[b*136:])
		}
	case "MXFP4":
		for b := 0; b < nBlocks; b++ {
			dequantMXFP4(dst[b*32:], src[b*17:])
		}
	}
	return nil
}

// F16ToF32Bits widens IEEE 754 binary16 bits to binary32 bits exactly:
// subnormals are normalized, and an infinity or NaN keeps its sign and
// payload (shifted into the top of the wider mantissa).
func F16ToF32Bits(h uint16) uint32 {
	sign := uint32(h>>15) << 31
	exp := uint32(h>>10) & 0x1f
	mant := uint32(h) & 0x3ff
	switch {
	case exp == 0 && mant == 0:
		return sign
	case exp == 0:
		e := uint32(127 - 15 + 1)
		for mant&0x400 == 0 {
			mant <<= 1
			e--
		}
		return sign | e<<23 | (mant&0x3ff)<<13
	case exp == 0x1f:
		return sign | 0xff<<23 | mant<<13
	default:
		return sign | (exp+127-15)<<23 | mant<<13
	}
}

// F16ToF32 converts an IEEE 754 binary16 bit pattern to float32.
func F16ToF32(h uint16) float32 {
	return math.Float32frombits(F16ToF32Bits(h))
}

// BF16ToF32 converts a bfloat16 bit pattern to float32.
func BF16ToF32(b uint16) float32 {
	return math.Float32frombits(uint32(b) << 16)
}

func dequantQ4_0(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	qs := src[2:18]
	for j := 0; j < 16; j++ {
		q := qs[j]
		dst[j] = float32(int(q&0x0f)-8) * d
		dst[j+16] = float32(int(q>>4)-8) * d
	}
}

func dequantQ4_1(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	m := F16ToF32(binary.LittleEndian.Uint16(src[2:4]))
	qs := src[4:20]
	for j := 0; j < 16; j++ {
		q := qs[j]
		dst[j] = float32(q&0x0f)*d + m
		dst[j+16] = float32(q>>4)*d + m
	}
}

func dequantQ5_0(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	qh := binary.LittleEndian.Uint32(src[2:6])
	qs := src[6:22]
	for j := 0; j < 16; j++ {
		xh0 := uint8(((qh >> uint(j)) << 4) & 0x10)
		xh1 := uint8((qh >> uint(j+12)) & 0x10)
		x0 := int((qs[j]&0x0f)|xh0) - 16
		x1 := int((qs[j]>>4)|xh1) - 16
		dst[j] = float32(x0) * d
		dst[j+16] = float32(x1) * d
	}
}

func dequantQ5_1(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	m := F16ToF32(binary.LittleEndian.Uint16(src[2:4]))
	qh := binary.LittleEndian.Uint32(src[4:8])
	qs := src[8:24]
	for j := 0; j < 16; j++ {
		xh0 := uint8(((qh >> uint(j)) << 4) & 0x10)
		xh1 := uint8((qh >> uint(j+12)) & 0x10)
		x0 := int((qs[j] & 0x0f) | xh0)
		x1 := int((qs[j] >> 4) | xh1)
		dst[j] = float32(x0)*d + m
		dst[j+16] = float32(x1)*d + m
	}
}

func dequantQ8_0(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	qs := src[2:34]
	for j := 0; j < 32; j++ {
		dst[j] = float32(int8(qs[j])) * d
	}
}

func dequantQ2K(dst []float32, src []byte) {
	scales := src[0:16]
	q := src[16:80]
	d := F16ToF32(binary.LittleEndian.Uint16(src[80:82]))
	dmin := F16ToF32(binary.LittleEndian.Uint16(src[82:84]))

	y := 0
	is := 0
	for n := 0; n < 256; n += 128 {
		qBase := (n / 128) * 32
		shift := uint(0)
		for j := 0; j < 4; j++ {
			sc := scales[is]
			is++
			dl := d * float32(sc&0x0f)
			ml := dmin * float32(sc>>4)
			for l := 0; l < 16; l++ {
				dst[y] = dl*float32((q[qBase+l]>>shift)&3) - ml
				y++
			}
			sc = scales[is]
			is++
			dl = d * float32(sc&0x0f)
			ml = dmin * float32(sc>>4)
			for l := 0; l < 16; l++ {
				dst[y] = dl*float32((q[qBase+l+16]>>shift)&3) - ml
				y++
			}
			shift += 2
		}
	}
}

func dequantQ3K(dst []float32, src []byte) {
	hm := src[0:32]
	q := src[32:96]
	rawScales := src[96:108]
	dAll := F16ToF32(binary.LittleEndian.Uint16(src[108:110]))

	const (
		kmask1 = uint32(0x03030303)
		kmask2 = uint32(0x0f0f0f0f)
	)
	a0 := binary.LittleEndian.Uint32(rawScales[0:4])
	a1 := binary.LittleEndian.Uint32(rawScales[4:8])
	tmp := binary.LittleEndian.Uint32(rawScales[8:12])
	var aux [4]uint32
	aux[0] = (a0 & kmask2) | (((tmp >> 0) & kmask1) << 4)
	aux[1] = (a1 & kmask2) | (((tmp >> 2) & kmask1) << 4)
	aux[2] = ((a0 >> 4) & kmask2) | (((tmp >> 4) & kmask1) << 4)
	aux[3] = ((a1 >> 4) & kmask2) | (((tmp >> 6) & kmask1) << 4)
	var scales [16]int8
	for i := 0; i < 4; i++ {
		scales[i*4+0] = int8(uint8(aux[i] >> 0))
		scales[i*4+1] = int8(uint8(aux[i] >> 8))
		scales[i*4+2] = int8(uint8(aux[i] >> 16))
		scales[i*4+3] = int8(uint8(aux[i] >> 24))
	}

	y := 0
	is := 0
	m := uint8(1)
	for n := 0; n < 256; n += 128 {
		qBase := (n / 128) * 32
		shift := uint(0)
		for j := 0; j < 4; j++ {
			dl := dAll * float32(int(scales[is])-32)
			is++
			for l := 0; l < 16; l++ {
				v := int((q[qBase+l] >> shift) & 3)
				if hm[l]&m == 0 {
					v -= 4
				}
				dst[y] = dl * float32(v)
				y++
			}
			dl = dAll * float32(int(scales[is])-32)
			is++
			for l := 0; l < 16; l++ {
				v := int((q[qBase+l+16] >> shift) & 3)
				if hm[l+16]&m == 0 {
					v -= 4
				}
				dst[y] = dl * float32(v)
				y++
			}
			shift += 2
			m <<= 1
		}
	}
}

func getScaleMinK4(j int, scales []byte) (sc, m uint8) {
	if j < 4 {
		return scales[j] & 63, scales[j+4] & 63
	}
	return (scales[j+4] & 0x0f) | ((scales[j-4] >> 6) << 4),
		(scales[j+4] >> 4) | ((scales[j] >> 6) << 4)
}

func dequantQ4K(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	dmin := F16ToF32(binary.LittleEndian.Uint16(src[2:4]))
	scales := src[4:16]
	q := src[16:144]

	y := 0
	is := 0
	for j := 0; j < 256; j += 64 {
		qBase := (j / 64) * 32
		sc, m := getScaleMinK4(is, scales)
		d1 := d * float32(sc)
		m1 := dmin * float32(m)
		sc, m = getScaleMinK4(is+1, scales)
		d2 := d * float32(sc)
		m2 := dmin * float32(m)
		for l := 0; l < 32; l++ {
			dst[y] = d1*float32(q[qBase+l]&0x0f) - m1
			y++
		}
		for l := 0; l < 32; l++ {
			dst[y] = d2*float32(q[qBase+l]>>4) - m2
			y++
		}
		is += 2
	}
}

func dequantQ5K(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	dmin := F16ToF32(binary.LittleEndian.Uint16(src[2:4]))
	scales := src[4:16]
	qh := src[16:48]
	ql := src[48:176]

	y := 0
	is := 0
	u1, u2 := uint8(1), uint8(2)
	for j := 0; j < 256; j += 64 {
		qBase := (j / 64) * 32
		sc, m := getScaleMinK4(is, scales)
		d1 := d * float32(sc)
		m1 := dmin * float32(m)
		sc, m = getScaleMinK4(is+1, scales)
		d2 := d * float32(sc)
		m2 := dmin * float32(m)
		for l := 0; l < 32; l++ {
			v := int(ql[qBase+l] & 0x0f)
			if qh[l]&u1 != 0 {
				v += 16
			}
			dst[y] = d1*float32(v) - m1
			y++
		}
		for l := 0; l < 32; l++ {
			v := int(ql[qBase+l] >> 4)
			if qh[l]&u2 != 0 {
				v += 16
			}
			dst[y] = d2*float32(v) - m2
			y++
		}
		is += 2
		u1 <<= 2
		u2 <<= 2
	}
}

func dequantQ6K(dst []float32, src []byte) {
	ql := src[0:128]
	qh := src[128:192]
	sc := src[192:208]
	d := F16ToF32(binary.LittleEndian.Uint16(src[208:210]))

	for n := 0; n < 256; n += 128 {
		qlBase := (n / 128) * 64
		qhBase := (n / 128) * 32
		scBase := (n / 128) * 8
		for l := 0; l < 32; l++ {
			is := l / 16
			q1 := int((ql[qlBase+l]&0x0f)|(((qh[qhBase+l]>>0)&3)<<4)) - 32
			q2 := int((ql[qlBase+l+32]&0x0f)|(((qh[qhBase+l]>>2)&3)<<4)) - 32
			q3 := int((ql[qlBase+l]>>4)|(((qh[qhBase+l]>>4)&3)<<4)) - 32
			q4 := int((ql[qlBase+l+32]>>4)|(((qh[qhBase+l]>>6)&3)<<4)) - 32
			dst[n+l+0] = d * float32(int8(sc[scBase+is+0])) * float32(q1)
			dst[n+l+32] = d * float32(int8(sc[scBase+is+2])) * float32(q2)
			dst[n+l+64] = d * float32(int8(sc[scBase+is+4])) * float32(q3)
			dst[n+l+96] = d * float32(int8(sc[scBase+is+6])) * float32(q4)
		}
	}
}

func dequantQ8K(dst []float32, src []byte) {
	d := math.Float32frombits(binary.LittleEndian.Uint32(src[0:4]))
	qs := src[4:260]
	for j := 0; j < 256; j++ {
		dst[j] = d * float32(int8(qs[j]))
	}
}

// kvaluesIQ4NL is ggml's non-linear 4-bit quantization table.
var kvaluesIQ4NL = [16]int8{-127, -104, -83, -65, -49, -35, -22, -10, 1, 13, 25, 38, 53, 69, 89, 113}

func dequantIQ4NL(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	qs := src[2:18]
	for j := 0; j < 16; j++ {
		dst[j] = d * float32(kvaluesIQ4NL[qs[j]&0x0f])
		dst[j+16] = d * float32(kvaluesIQ4NL[qs[j]>>4])
	}
}

func dequantIQ4XS(dst []float32, src []byte) {
	d := F16ToF32(binary.LittleEndian.Uint16(src[0:2]))
	scalesH := binary.LittleEndian.Uint16(src[2:4])
	scalesL := src[4:8]
	qs := src[8:136]
	for ib := 0; ib < 8; ib++ {
		ls := int((scalesL[ib/2]>>uint(4*(ib%2)))&0x0f) | int(((scalesH>>uint(2*ib))&3)<<4)
		dl := d * float32(ls-32)
		qBase := ib * 16
		yBase := ib * 32
		for j := 0; j < 16; j++ {
			dst[yBase+j] = dl * float32(kvaluesIQ4NL[qs[qBase+j]&0x0f])
			dst[yBase+j+16] = dl * float32(kvaluesIQ4NL[qs[qBase+j]>>4])
		}
	}
}

// kvaluesMXFP4 holds 2× the FP4 E2M1 grid values, paired with e8m0ToF32Half.
var kvaluesMXFP4 = [16]int8{0, 1, 2, 3, 4, 6, 8, 12, 0, -1, -2, -3, -4, -6, -8, -12}

func e8m0ToF32Half(x uint8) float32 {
	if x < 2 {
		return math.Float32frombits(uint32(0x00200000) << x)
	}
	return math.Float32frombits(uint32(x-1) << 23)
}

func dequantMXFP4(dst []float32, src []byte) {
	d := e8m0ToF32Half(src[0])
	qs := src[1:17]
	for j := 0; j < 16; j++ {
		dst[j] = float32(kvaluesMXFP4[qs[j]&0x0f]) * d
		dst[j+16] = float32(kvaluesMXFP4[qs[j]>>4]) * d
	}
}
