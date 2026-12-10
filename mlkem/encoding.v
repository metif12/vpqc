module mlkem

@[inline]
fn compress_coeff(d int, x i16) u16 {
	norm := u64(normalize_q(x))
	mask := (u64(1) << u64(d)) - 1
	return u16((((norm << u64(d)) + u64(1664)) / u64(q)) & mask)
}

@[inline]
fn decompress_coeff(d int, y u16) i16 {
	return i16(((u64(y) * u64(q)) + (u64(1) << u64(d - 1))) >> u64(d))
}

@[direct_array_access]
fn byte_encode_12(poly Poly) []u8 {
	p := poly_reduce(poly)
	mut out := []u8{len: 384}
	for i in 0 .. 128 {
		t0 := u16(p[2 * i])
		t1 := u16(p[2 * i + 1])
		out[3 * i] = u8(t0)
		out[3 * i + 1] = u8((t0 >> 8) | (t1 << 4))
		out[3 * i + 2] = u8(t1 >> 4)
	}
	return out
}

// Decodes 384 bytes into 256 12-bit integers without modulus rejection (FIPS 203 Alg. 6 for dk_pke).
@[direct_array_access]
fn byte_decode_12(bytes []u8) Poly {
	mut out := Poly{}
	for i in 0 .. 128 {
		b0 := u16(bytes[3 * i])
		b1 := u16(bytes[3 * i + 1])
		b2 := u16(bytes[3 * i + 2])
		c0 := (b0 | (b1 << 8)) & 0x0fff
		c1 := ((b1 >> 4) | (b2 << 4)) & 0x0fff
		out[2 * i] = i16(c0 % u16(q))
		out[2 * i + 1] = i16(c1 % u16(q))
	}
	return out
}

// Decodes 384 bytes into 256 coefficients in [0, q - 1], failing if any coefficient >= 3329
// (FIPS 203 Section 7.2 encapsulation key modulus check).
@[direct_array_access]
fn byte_decode_12_checked(bytes []u8) !Poly {
	if bytes.len != 384 {
		return error('mlkem: invalid 12-bit polynomial byte length ${bytes.len}')
	}
	mut out := Poly{}
	for i in 0 .. 128 {
		b0 := u16(bytes[3 * i])
		b1 := u16(bytes[3 * i + 1])
		b2 := u16(bytes[3 * i + 2])
		c0 := (b0 | (b1 << 8)) & 0x0fff
		c1 := ((b1 >> 4) | (b2 << 4)) & 0x0fff
		if c0 >= u16(q) || c1 >= u16(q) {
			return error('mlkem: encapsulation key coefficient out of range [0, 3328]')
		}
		out[2 * i] = i16(c0)
		out[2 * i + 1] = i16(c1)
	}
	return out
}

@[direct_array_access]
fn poly_compress_encode(d int, poly Poly) []u8 {
	match d {
		1 {
			mut out := []u8{len: 32}
			for i in 0 .. 32 {
				mut b := u8(0)
				for j in 0 .. 8 {
					b |= u8(compress_coeff(1, poly[8 * i + j])) << u8(j)
				}
				out[i] = b
			}
			return out
		}
		4 {
			mut out := []u8{len: 128}
			for i in 0 .. 128 {
				t0 := u8(compress_coeff(4, poly[2 * i]))
				t1 := u8(compress_coeff(4, poly[2 * i + 1]))
				out[i] = t0 | (t1 << 4)
			}
			return out
		}
		5 {
			mut out := []u8{len: 160}
			for i in 0 .. 32 {
				t0 := compress_coeff(5, poly[8 * i + 0])
				t1 := compress_coeff(5, poly[8 * i + 1])
				t2 := compress_coeff(5, poly[8 * i + 2])
				t3 := compress_coeff(5, poly[8 * i + 3])
				t4 := compress_coeff(5, poly[8 * i + 4])
				t5 := compress_coeff(5, poly[8 * i + 5])
				t6 := compress_coeff(5, poly[8 * i + 6])
				t7 := compress_coeff(5, poly[8 * i + 7])
				out[5 * i + 0] = u8(t0 | (t1 << 5))
				out[5 * i + 1] = u8((t1 >> 3) | (t2 << 2) | (t3 << 7))
				out[5 * i + 2] = u8((t3 >> 1) | (t4 << 4))
				out[5 * i + 3] = u8((t4 >> 4) | (t5 << 1) | (t6 << 6))
				out[5 * i + 4] = u8((t6 >> 2) | (t7 << 3))
			}
			return out
		}
		10 {
			mut out := []u8{len: 320}
			for i in 0 .. 64 {
				t0 := compress_coeff(10, poly[4 * i + 0])
				t1 := compress_coeff(10, poly[4 * i + 1])
				t2 := compress_coeff(10, poly[4 * i + 2])
				t3 := compress_coeff(10, poly[4 * i + 3])
				out[5 * i + 0] = u8(t0)
				out[5 * i + 1] = u8((t0 >> 8) | (t1 << 2))
				out[5 * i + 2] = u8((t1 >> 6) | (t2 << 4))
				out[5 * i + 3] = u8((t2 >> 4) | (t3 << 6))
				out[5 * i + 4] = u8(t3 >> 2)
			}
			return out
		}
		else {
			// d == 11
			mut out := []u8{len: 352}
			for i in 0 .. 32 {
				t0 := compress_coeff(11, poly[8 * i + 0])
				t1 := compress_coeff(11, poly[8 * i + 1])
				t2 := compress_coeff(11, poly[8 * i + 2])
				t3 := compress_coeff(11, poly[8 * i + 3])
				t4 := compress_coeff(11, poly[8 * i + 4])
				t5 := compress_coeff(11, poly[8 * i + 5])
				t6 := compress_coeff(11, poly[8 * i + 6])
				t7 := compress_coeff(11, poly[8 * i + 7])
				out[11 * i + 0] = u8(t0)
				out[11 * i + 1] = u8((t0 >> 8) | (t1 << 3))
				out[11 * i + 2] = u8((t1 >> 5) | (t2 << 6))
				out[11 * i + 3] = u8(t2 >> 2)
				out[11 * i + 4] = u8((t2 >> 10) | (t3 << 1))
				out[11 * i + 5] = u8((t3 >> 7) | (t4 << 4))
				out[11 * i + 6] = u8((t4 >> 4) | (t5 << 7))
				out[11 * i + 7] = u8(t5 >> 1)
				out[11 * i + 8] = u8((t5 >> 9) | (t6 << 2))
				out[11 * i + 9] = u8((t6 >> 6) | (t7 << 5))
				out[11 * i + 10] = u8(t7 >> 3)
			}
			return out
		}
	}
}

@[direct_array_access]
fn poly_decode_decompress(d int, bytes []u8) Poly {
	mut out := Poly{}
	match d {
		1 {
			for i in 0 .. 32 {
				b := bytes[i]
				for j in 0 .. 8 {
					out[8 * i + j] = decompress_coeff(1, u16((b >> u8(j)) & 1))
				}
			}
		}
		4 {
			for i in 0 .. 128 {
				b := bytes[i]
				out[2 * i] = decompress_coeff(4, u16(b & 0x0f))
				out[2 * i + 1] = decompress_coeff(4, u16(b >> 4))
			}
		}
		5 {
			for i in 0 .. 32 {
				r0 := u16(bytes[5 * i + 0])
				r1 := u16(bytes[5 * i + 1])
				r2 := u16(bytes[5 * i + 2])
				r3 := u16(bytes[5 * i + 3])
				r4 := u16(bytes[5 * i + 4])
				out[8 * i + 0] = decompress_coeff(5, r0 & 0x1f)
				out[8 * i + 1] = decompress_coeff(5, ((r0 >> 5) | (r1 << 3)) & 0x1f)
				out[8 * i + 2] = decompress_coeff(5, (r1 >> 2) & 0x1f)
				out[8 * i + 3] = decompress_coeff(5, ((r1 >> 7) | (r2 << 1)) & 0x1f)
				out[8 * i + 4] = decompress_coeff(5, ((r2 >> 4) | (r3 << 4)) & 0x1f)
				out[8 * i + 5] = decompress_coeff(5, (r3 >> 1) & 0x1f)
				out[8 * i + 6] = decompress_coeff(5, ((r3 >> 6) | (r4 << 2)) & 0x1f)
				out[8 * i + 7] = decompress_coeff(5, (r4 >> 3) & 0x1f)
			}
		}
		10 {
			for i in 0 .. 64 {
				r0 := u16(bytes[5 * i + 0])
				r1 := u16(bytes[5 * i + 1])
				r2 := u16(bytes[5 * i + 2])
				r3 := u16(bytes[5 * i + 3])
				r4 := u16(bytes[5 * i + 4])
				out[4 * i + 0] = decompress_coeff(10, (r0 | (r1 << 8)) & 0x3ff)
				out[4 * i + 1] = decompress_coeff(10, ((r1 >> 2) | (r2 << 6)) & 0x3ff)
				out[4 * i + 2] = decompress_coeff(10, ((r2 >> 4) | (r3 << 4)) & 0x3ff)
				out[4 * i + 3] = decompress_coeff(10, ((r3 >> 6) | (r4 << 2)) & 0x3ff)
			}
		}
		else {
			// d == 11
			for i in 0 .. 32 {
				r0 := u16(bytes[11 * i + 0])
				r1 := u16(bytes[11 * i + 1])
				r2 := u16(bytes[11 * i + 2])
				r3 := u16(bytes[11 * i + 3])
				r4 := u16(bytes[11 * i + 4])
				r5 := u16(bytes[11 * i + 5])
				r6 := u16(bytes[11 * i + 6])
				r7 := u16(bytes[11 * i + 7])
				r8 := u16(bytes[11 * i + 8])
				r9 := u16(bytes[11 * i + 9])
				r10 := u16(bytes[11 * i + 10])
				out[8 * i + 0] = decompress_coeff(11, (r0 | (r1 << 8)) & 0x7ff)
				out[8 * i + 1] = decompress_coeff(11, ((r1 >> 3) | (r2 << 5)) & 0x7ff)
				out[8 * i + 2] = decompress_coeff(11, ((r2 >> 6) | (r3 << 2) | (r4 << 10)) & 0x7ff)
				out[8 * i + 3] = decompress_coeff(11, ((r4 >> 1) | (r5 << 7)) & 0x7ff)
				out[8 * i + 4] = decompress_coeff(11, ((r5 >> 4) | (r6 << 4)) & 0x7ff)
				out[8 * i + 5] = decompress_coeff(11, ((r6 >> 7) | (r7 << 1) | (r8 << 9)) & 0x7ff)
				out[8 * i + 6] = decompress_coeff(11, ((r8 >> 2) | (r9 << 6)) & 0x7ff)
				out[8 * i + 7] = decompress_coeff(11, ((r9 >> 5) | (r10 << 3)) & 0x7ff)
			}
		}
	}
	return out
}
