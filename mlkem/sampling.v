module mlkem

import crypto.sha3

// sample_ntt implements FIPS 203 Algorithm 7 (SampleNTT) using SHAKE-128.
// Note: `rho || j || i` uses public matrix seed `rho` and public indices.
@[direct_array_access]
fn sample_ntt(rho []u8, col u8, row u8) Poly {
	mut xof := sha3.new_shake128()
	xof.write(rho)
	xof.write([col, row])

	mut out := Poly{}
	mut j := 0
	for j < n {
		buf := xof.read(3)
		d1 := u16(buf[0]) | ((u16(buf[1]) & 0x0f) << 8)
		d2 := (u16(buf[1]) >> 4) | (u16(buf[2]) << 4)
		if d1 < u16(q) {
			out[j] = i16(d1)
			j++
		}
		if d2 < u16(q) && j < n {
			out[j] = i16(d2)
			j++
		}
	}
	return out
}

// prf computes SHAKE-256(s || b, 64 * eta) per FIPS 203 Section 4.1.
fn prf(eta int, seed []u8, b u8) []u8 {
	mut input := []u8{len: seed.len + 1}
	copy(mut input, seed)
	input[seed.len] = b
	return sha3.shake256(input, 64 * eta)
}

// sample_poly_cbd implements FIPS 203 Algorithm 8 (SamplePolyCBD_eta) for eta in {2, 3}.
fn sample_poly_cbd(eta int, bytes []u8) Poly {
	mut out := Poly{}
	if eta == 2 {
		for i in 0 .. 32 {
			idx := 4 * i
			t := u32(bytes[idx]) | (u32(bytes[idx + 1]) << 8) | (u32(bytes[idx + 2]) << 16) | (u32(bytes[idx + 3]) << 24)
			mut d := t & u32(0x55555555)
			d += (t >> 1) & u32(0x55555555)
			for j in 0 .. 8 {
				a := i16((d >> u32(4 * j)) & 0x3)
				b := i16((d >> u32(4 * j + 2)) & 0x3)
				out[8 * i + j] = a - b
			}
		}
		return out
	}
	// eta == 3
	for i in 0 .. 64 {
		idx := 3 * i
		t := u32(bytes[idx]) | (u32(bytes[idx + 1]) << 8) | (u32(bytes[idx + 2]) << 16)
		mut d := t & u32(0x00249249)
		d += (t >> 1) & u32(0x00249249)
		d += (t >> 2) & u32(0x00249249)
		for j in 0 .. 4 {
			a := i16((d >> u32(6 * j)) & 0x7)
			b := i16((d >> u32(6 * j + 3)) & 0x7)
			out[4 * i + j] = a - b
		}
	}
	return out
}
