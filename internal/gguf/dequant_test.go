package gguf

import (
	"encoding/binary"
	"math"
	"testing"
)

func f32ToF16Bits(f float32) uint16 {
	// Exact for simple test constants (powers of two, small integers, halves).
	bits := math.Float32bits(f)
	sign := uint16((bits >> 16) & 0x8000)
	exp := int((bits>>23)&0xff) - 127
	mant := bits & 0x7fffff
	if f == 0 {
		return sign
	}
	if exp+15 <= 0 {
		return sign
	}
	if exp+15 >= 31 {
		return sign | 0x7c00
	}
	return sign | uint16(exp+15)<<10 | uint16(mant>>13)
}

func assertNear(t *testing.T, label string, got, want []float32, tol float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len=%d, want %d", label, len(got), len(want))
	}
	for i := range want {
		diff := got[i] - want[i]
		if diff < 0 {
			diff = -diff
		}
		if diff > tol || math.IsNaN(float64(got[i])) {
			t.Fatalf("%s[%d] = %g, want %g (diff %g > %g)", label, i, got[i], want[i], diff, tol)
		}
	}
}

func TestF16ToF32(t *testing.T) {
	cases := []struct {
		h    uint16
		want float32
	}{
		{0x0000, 0},
		{0x3c00, 1.0},
		{0xbc00, -1.0},
		{0x3800, 0.5},
		{0x4000, 2.0},
		{0x0001, float32(math.Ldexp(1, -24))}, // smallest subnormal
		{0x03ff, float32(1023.0 * math.Ldexp(1, -24))}, // largest subnormal
		{0x0400, float32(math.Ldexp(1, -14))},          // smallest normal
		{0x7bff, 65504.0},                              // largest finite
	}
	for _, tc := range cases {
		got := F16ToF32(tc.h)
		if got != tc.want {
			t.Errorf("F16ToF32(0x%04x) = %g, want %g", tc.h, got, tc.want)
		}
	}
	if !math.IsInf(float64(F16ToF32(0x7c00)), 1) {
		t.Errorf("F16ToF32(+inf) was not +inf")
	}
	if !math.IsInf(float64(F16ToF32(0xfc00)), -1) {
		t.Errorf("F16ToF32(-inf) was not -inf")
	}
	if !math.IsNaN(float64(F16ToF32(0x7e01))) {
		t.Errorf("F16ToF32(NaN) was not NaN")
	}
}

func TestDequantFloats(t *testing.T) {
	// F32
	var src32 [8]byte
	binary.LittleEndian.PutUint32(src32[0:4], math.Float32bits(1.25))
	binary.LittleEndian.PutUint32(src32[4:8], math.Float32bits(-3.5))
	dst := make([]float32, 2)
	if err := Dequantize("F32", dst, src32[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "F32", dst, []float32{1.25, -3.5}, 0)

	// F16
	var src16 [4]byte
	binary.LittleEndian.PutUint16(src16[0:2], f32ToF16Bits(0.5))
	binary.LittleEndian.PutUint16(src16[2:4], f32ToF16Bits(-2.0))
	if err := Dequantize("F16", dst, src16[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "F16", dst, []float32{0.5, -2.0}, 0)

	// BF16
	var srcBF [4]byte
	binary.LittleEndian.PutUint16(srcBF[0:2], uint16(math.Float32bits(1.5)>>16))
	binary.LittleEndian.PutUint16(srcBF[2:4], uint16(math.Float32bits(-4.0)>>16))
	if err := Dequantize("BF16", dst, srcBF[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "BF16", dst, []float32{1.5, -4.0}, 0)
}

func TestDequantQ4_0(t *testing.T) {
	var blk [18]byte
	binary.LittleEndian.PutUint16(blk[0:2], f32ToF16Bits(0.5))
	want := make([]float32, 32)
	for j := 0; j < 16; j++ {
		lo := uint8(j)
		hi := uint8(15 - j)
		blk[2+j] = lo | (hi << 4)
		want[j] = float32(int(lo)-8) * 0.5
		want[j+16] = float32(int(hi)-8) * 0.5
	}
	got := make([]float32, 32)
	if err := Dequantize("Q4_0", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q4_0", got, want, 0)
}

func TestDequantQ4_1(t *testing.T) {
	var blk [20]byte
	binary.LittleEndian.PutUint16(blk[0:2], f32ToF16Bits(0.25))
	binary.LittleEndian.PutUint16(blk[2:4], f32ToF16Bits(-1.0))
	want := make([]float32, 32)
	for j := 0; j < 16; j++ {
		lo := uint8(j)
		hi := uint8((j * 3) & 0x0f)
		blk[4+j] = lo | (hi << 4)
		want[j] = float32(lo)*0.25 - 1.0
		want[j+16] = float32(hi)*0.25 - 1.0
	}
	got := make([]float32, 32)
	if err := Dequantize("Q4_1", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q4_1", got, want, 0)
}

func TestDequantQ5_0AndQ5_1(t *testing.T) {
	qh := uint32(0xa5a55a5a)

	// Q5_0
	var b0 [22]byte
	binary.LittleEndian.PutUint16(b0[0:2], f32ToF16Bits(0.5))
	binary.LittleEndian.PutUint32(b0[2:6], qh)
	want0 := make([]float32, 32)
	for j := 0; j < 16; j++ {
		lo := uint8(j)
		hi := uint8(15 - j)
		b0[6+j] = lo | (hi << 4)
		hb0 := int((qh >> uint(j)) & 1)
		hb1 := int((qh >> uint(j+16)) & 1)
		want0[j] = float32((int(lo)|(hb0<<4))-16) * 0.5
		want0[j+16] = float32((int(hi)|(hb1<<4))-16) * 0.5
	}
	got0 := make([]float32, 32)
	if err := Dequantize("Q5_0", got0, b0[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q5_0", got0, want0, 0)

	// Q5_1
	var b1 [24]byte
	binary.LittleEndian.PutUint16(b1[0:2], f32ToF16Bits(0.25))
	binary.LittleEndian.PutUint16(b1[2:4], f32ToF16Bits(2.0))
	binary.LittleEndian.PutUint32(b1[4:8], qh)
	want1 := make([]float32, 32)
	for j := 0; j < 16; j++ {
		lo := uint8(j)
		hi := uint8(15 - j)
		b1[8+j] = lo | (hi << 4)
		hb0 := int((qh >> uint(j)) & 1)
		hb1 := int((qh >> uint(j+16)) & 1)
		want1[j] = float32(int(lo)|(hb0<<4))*0.25 + 2.0
		want1[j+16] = float32(int(hi)|(hb1<<4))*0.25 + 2.0
	}
	got1 := make([]float32, 32)
	if err := Dequantize("Q5_1", got1, b1[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q5_1", got1, want1, 0)
}

func TestDequantQ8_0AndQ8K(t *testing.T) {
	var b80 [34]byte
	binary.LittleEndian.PutUint16(b80[0:2], f32ToF16Bits(0.125))
	want80 := make([]float32, 32)
	for j := 0; j < 32; j++ {
		v := int8(j - 16)
		b80[2+j] = byte(v)
		want80[j] = float32(v) * 0.125
	}
	got80 := make([]float32, 32)
	if err := Dequantize("Q8_0", got80, b80[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q8_0", got80, want80, 0)

	var b8k [292]byte
	binary.LittleEndian.PutUint32(b8k[0:4], math.Float32bits(0.25))
	want8k := make([]float32, 256)
	for j := 0; j < 256; j++ {
		v := int8(j - 128)
		b8k[4+j] = byte(v)
		want8k[j] = float32(v) * 0.25
	}
	got8k := make([]float32, 256)
	if err := Dequantize("Q8_K", got8k, b8k[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "Q8_K", got8k, want8k, 0)
}

func TestDequantQ2K(t *testing.T) {
	var blk [84]byte
	// Set scales[is] = (min=1 << 4) | (sc=2) for is=0..15, d=0.5, dmin=0.25
	for i := 0; i < 16; i++ {
		blk[i] = byte((1 << 4) | 2)
	}
	// Pattern in qs: every byte 0b11_10_01_00 = 0xE4 -> shifts 0,2,4,6 give 0,1,2,3
	for i := 0; i < 64; i++ {
		blk[16+i] = 0xE4
	}
	binary.LittleEndian.PutUint16(blk[80:82], f32ToF16Bits(0.5))
	binary.LittleEndian.PutUint16(blk[82:84], f32ToF16Bits(0.25))

	got := make([]float32, 256)
	if err := Dequantize("Q2_K", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	// dl = 0.5*2 = 1.0, ml = 0.25*1 = 0.25
	// Within each 128-element half, shift j=0..3 produces 32 elements of value j - 0.25.
	want := make([]float32, 256)
	for half := 0; half < 2; half++ {
		for j := 0; j < 4; j++ {
			for k := 0; k < 32; k++ {
				want[half*128+j*32+k] = float32(j) - 0.25
			}
		}
	}
	assertNear(t, "Q2_K", got, want, 0)
}

func TestDequantQ3K(t *testing.T) {
	var blk [110]byte
	// All hmask bits 0 => every value has -4 applied.
	// qs all 0xE4 => shift j=0..3 yields raw 2-bit value j => signed (j - 4) in {-4,-3,-2,-1}.
	for i := 0; i < 64; i++ {
		blk[32+i] = 0xE4
	}
	// Pack all 16 6-bit scales as 34 (so scale - 32 = +2):
	// low 4 bits = 2 (0x22 in bytes 0..7), high 2 bits = 2 (0xAA in bytes 8..11).
	for i := 0; i < 8; i++ {
		blk[96+i] = 0x22
	}
	for i := 8; i < 12; i++ {
		blk[96+i] = 0xAA
	}
	binary.LittleEndian.PutUint16(blk[108:110], f32ToF16Bits(0.5))

	got := make([]float32, 256)
	if err := Dequantize("Q3_K", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	// dl = 0.5 * (34 - 32) = 1.0
	want := make([]float32, 256)
	for half := 0; half < 2; half++ {
		for j := 0; j < 4; j++ {
			for k := 0; k < 32; k++ {
				want[half*128+j*32+k] = float32(j - 4)
			}
		}
	}
	assertNear(t, "Q3_K", got, want, 0)
}

func TestDequantQ4K(t *testing.T) {
	var blk [144]byte
	binary.LittleEndian.PutUint16(blk[0:2], f32ToF16Bits(0.5))  // d
	binary.LittleEndian.PutUint16(blk[2:4], f32ToF16Bits(0.25)) // dmin
	// Pack 8 scales (sc = 2) and 8 mins (m = 4):
	// j=0..3: scales[j] = sc | (hi2_of_sc[j+4]<<6) = 2
	//         scales[j+4] = m | (hi2_of_m[j+4]<<6) = 4
	// j=4..7: scales[j+4] = (sc&0xf) | ((m&0xf)<<4) = 0x42
	for j := 0; j < 4; j++ {
		blk[4+j] = 2
		blk[4+j+4] = 4
		blk[4+j+8] = 0x42
	}
	// qs: low nibble = 3, high nibble = 11 -> 0xB3
	for i := 0; i < 128; i++ {
		blk[16+i] = 0xB3
	}
	got := make([]float32, 256)
	if err := Dequantize("Q4_K", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	// d1 = d2 = 0.5*2 = 1.0, m1 = m2 = 0.25*4 = 1.0
	// First 32 of each 64: 1.0*3 - 1.0 = 2.0; second 32: 1.0*11 - 1.0 = 10.0.
	want := make([]float32, 256)
	for g := 0; g < 4; g++ {
		for l := 0; l < 32; l++ {
			want[g*64+l] = 2.0
			want[g*64+32+l] = 10.0
		}
	}
	assertNear(t, "Q4_K", got, want, 0)
}

func TestDequantQ5K(t *testing.T) {
	var blk [176]byte
	binary.LittleEndian.PutUint16(blk[0:2], f32ToF16Bits(0.5))
	binary.LittleEndian.PutUint16(blk[2:4], f32ToF16Bits(0.25))
	for j := 0; j < 4; j++ {
		blk[4+j] = 2
		blk[4+j+4] = 4
		blk[4+j+8] = 0x42
	}
	// qh all 0x55 (bits 0,2,4,6 set => u1 matches, u2 does not!)
	for i := 0; i < 32; i++ {
		blk[16+i] = 0x55
	}
	// ql all 0x21 (low nibble 1, high nibble 2)
	for i := 0; i < 128; i++ {
		blk[48+i] = 0x21
	}
	got := make([]float32, 256)
	if err := Dequantize("Q5_K", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	// d=1.0, m=1.0. Low half gets +16 => (1+16)*1 - 1 = 16. High half gets +0 => 2*1 - 1 = 1.
	want := make([]float32, 256)
	for g := 0; g < 4; g++ {
		for l := 0; l < 32; l++ {
			want[g*64+l] = 16.0
			want[g*64+32+l] = 1.0
		}
	}
	assertNear(t, "Q5_K", got, want, 0)
}

func TestDequantQ6K(t *testing.T) {
	var blk [210]byte
	// ql = 0x00, qh = 0xFF (every 2-bit pair is 3 => (3<<4) - 32 = 48 - 32 = +16)
	for i := 0; i < 64; i++ {
		blk[128+i] = 0xFF
	}
	// scales = -2 (signed int8)
	for i := 0; i < 16; i++ {
		s := int8(-2)
		blk[192+i] = byte(s)
	}
	binary.LittleEndian.PutUint16(blk[208:210], f32ToF16Bits(0.25))

	got := make([]float32, 256)
	if err := Dequantize("Q6_K", got, blk[:]); err != nil {
		t.Fatal(err)
	}
	// 0.25 * (-2) * 16 = -8.0 everywhere
	want := make([]float32, 256)
	for i := range want {
		want[i] = -8.0
	}
	assertNear(t, "Q6_K", got, want, 0)
}

func TestDequantIQ4AndMXFP4(t *testing.T) {
	// IQ4_NL
	var nl [18]byte
	binary.LittleEndian.PutUint16(nl[0:2], f32ToF16Bits(0.5))
	wantNL := make([]float32, 32)
	for j := 0; j < 16; j++ {
		nl[2+j] = byte(j) | byte((15-j)<<4)
		wantNL[j] = 0.5 * float32(kvaluesIQ4NL[j])
		wantNL[j+16] = 0.5 * float32(kvaluesIQ4NL[15-j])
	}
	gotNL := make([]float32, 32)
	if err := Dequantize("IQ4_NL", gotNL, nl[:]); err != nil {
		t.Fatal(err)
	}
	assertNear(t, "IQ4_NL", gotNL, wantNL, 0)

	// IQ4_XS: d=0.5, ls=34 (so ls-32 = +2, dl=1.0)
	var xs [136]byte
	binary.LittleEndian.PutUint16(xs[0:2], f32ToF16Bits(0.5))
	binary.LittleEndian.PutUint16(xs[2:4], 0xAAAA) // high 2 bits = 2 for all 8 sub-blocks
	for i := 0; i < 4; i++ {
		xs[4+i] = 0x22 // low 4 bits = 2 => ls = 32 + 2 = 34
	}
	for i := 0; i < 128; i++ {
		xs[8+i] = 0x80 // low=0 (-127), high=8 (+1)
	}
	gotXS := make([]float32, 256)
	if err := Dequantize("IQ4_XS", gotXS, xs[:]); err != nil {
		t.Fatal(err)
	}
	wantXS := make([]float32, 256)
	for ib := 0; ib < 8; ib++ {
		for j := 0; j < 16; j++ {
			wantXS[ib*32+j] = -127.0
			wantXS[ib*32+16+j] = 1.0
		}
	}
	assertNear(t, "IQ4_XS", gotXS, wantXS, 0)

	// MXFP4: e=127 => e8m0ToF32Half(127) = 0.5; nibbles 0x92 => low=2 (+2*0.5=1.0), high=9 (-1*0.5=-0.5)
	var mx [17]byte
	mx[0] = 127
	for j := 0; j < 16; j++ {
		mx[1+j] = 0x92
	}
	gotMX := make([]float32, 32)
	if err := Dequantize("MXFP4", gotMX, mx[:]); err != nil {
		t.Fatal(err)
	}
	wantMX := make([]float32, 32)
	for j := 0; j < 16; j++ {
		wantMX[j] = 1.0
		wantMX[j+16] = -0.5
	}
	assertNear(t, "MXFP4", gotMX, wantMX, 0)
}

func TestDequantErrors(t *testing.T) {
	if err := Dequantize("IQ1_S", make([]float32, 256), make([]byte, 50)); err == nil {
		t.Fatal("expected error for unsupported type IQ1_S")
	}
	if err := Dequantize("Q4_0", make([]float32, 32), make([]byte, 17)); err == nil {
		t.Fatal("expected error for truncated Q4_0 block")
	}
	if err := Dequantize("Q4_0", make([]float32, 31), make([]byte, 18)); err == nil {
		t.Fatal("expected error for mismatched destination length")
	}
}
