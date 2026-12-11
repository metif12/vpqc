module hybrid

import vpqc.subtle

// Pure-V X448 function (RFC 7748) over GF(2^448 - 2^224 - 1).
// Radix-2^32 limbs (14 per element) with branchless conditional swaps in
// the Montgomery ladder and fixed unconditional limb-folding passes in
// `fe448_reduce` (avoiding secret-dependent branches; formal `dudect`
// side-channel verification is still pending). V stdlib `x.crypto.curve25519`
// provides X25519 only, hence this local implementation for the
// MLKEM1024+X448 profile. Not a general-purpose Curve448 public API.

const fe448_prime_limbs = [u32(0xffffffff), 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
	0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]

struct Fe448 {
mut:
	d [14]u32
}

fn fe448_zero() Fe448 {
	return Fe448{}
}

fn fe448_one() Fe448 {
	mut r := Fe448{}
	r.d[0] = 1
	return r
}

fn fe448_from_u64(v u64) Fe448 {
	mut r := Fe448{}
	r.d[0] = u32(v & 0xffffffff)
	r.d[1] = u32(v >> 32)
	return r
}

// fe448_reduce folds a wide (base 2^32, up to 30 limbs) value modulo
// p = 2^448 - 2^224 - 1 using 2^448 == 2^224 + 1 (mod p) in a fixed,
// unconditional number of passes (avoiding secret-dependent branches;
// formal `dudect` side-channel verification is still pending), then
// applies a branchless conditional subtraction of p.
fn fe448_reduce(mut x [30]u64) Fe448 {
	for _ in 0 .. 4 {
		// Carry-propagate to canonical base-2^32 limbs.
		for i in 0 .. 29 {
			carry := x[i] >> 32
			x[i] &= 0xffffffff
			x[i + 1] += carry
		}
		// Term d_i * 2^(32i) (i >= 14) is congruent to
		// d_i * 2^(32(i-14)) + d_i * 2^(32(i-7)) (mod p).
		for i := 29; i >= 14; i-- {
			v := x[i]
			x[i - 14] += v
			x[i - 7] += v
			x[i] = 0
		}
	}
	// Final carry propagation so limbs 0..13 are canonical in [0, 2^32).
	for i in 0 .. 13 {
		carry := x[i] >> 32
		x[i] &= 0xffffffff
		x[i + 1] += carry
	}
	mut r := Fe448{}
	for i in 0 .. 14 {
		r.d[i] = u32(x[i] & 0xffffffff)
	}
	// Branchless conditional subtraction of p: subtract p iff x >= p
	// (final borrow of x - p is 0 exactly in that case).
	mut borrow := u64(0)
	for i in 0 .. 14 {
		diff := u64(r.d[i]) - u64(fe448_prime_limbs[i]) - borrow
		borrow = (diff >> 63) & 1
	}
	mask := u64(0) - (u64(1) - borrow)
	mut b2 := u64(0)
	for i in 0 .. 14 {
		sub := u64(fe448_prime_limbs[i]) & mask
		diff := u64(r.d[i]) - sub - b2
		b2 = (diff >> 63) & 1
		r.d[i] = u32(diff & 0xffffffff)
	}
	return r
}

fn fe448_add(a Fe448, b Fe448) Fe448 {
	mut wide := [30]u64{}
	for i in 0 .. 14 {
		wide[i] = u64(a.d[i]) + u64(b.d[i])
	}
	return fe448_reduce(mut wide)
}

fn fe448_sub(a Fe448, b Fe448) Fe448 {
	// a - b + p with signed limb carries (each limb sum may leave
	// [0, 2^32) in either direction), then reduce the possible final
	// carry into canonical form. Result is in [0, p) because a, b < p.
	mut wide := [30]u64{}
	mut carry := i64(0)
	for i in 0 .. 14 {
		acc := i64(a.d[i]) + i64(fe448_prime_limbs[i]) - i64(b.d[i]) + carry
		wide[i] = u64(u32(acc & 0xffffffff))
		carry = acc >> 32
	}
	wide[14] = u64(carry)
	return fe448_reduce(mut wide)
}

fn fe448_mul(a Fe448, b Fe448) Fe448 {
	mut prod := [30]u64{}
	for i in 0 .. 14 {
		mut carry := u128(0)
		for j in 0 .. 14 {
			acc := u128(prod[i + j]) + u128(a.d[i]) * u128(b.d[j]) + carry
			prod[i + j] = u64(acc & 0xffffffff)
			carry = acc >> 32
		}
		prod[i + 14] = u64(carry)
	}
	return fe448_reduce(mut prod)
}

fn fe448_mul_small(a Fe448, m u32) Fe448 {
	mut wide := [30]u64{}
	mut carry := u128(0)
	for i in 0 .. 14 {
		acc := u128(a.d[i]) * u128(m) + carry
		wide[i] = u64(acc & 0xffffffff)
		carry = acc >> 32
	}
	wide[14] = u64(carry)
	return fe448_reduce(mut wide)
}

// fe448_cswap branchlessly swaps a and b when swap == 1 (RFC 7748 §5).
fn fe448_cswap(swap u32, mut a Fe448, mut b Fe448) {
	mask := u32(0) - swap
	for i in 0 .. 14 {
		dummy := mask & (a.d[i] ^ b.d[i])
		a.d[i] ^= dummy
		b.d[i] ^= dummy
	}
}

// fe448_inv computes a^(p-2) by square-and-multiply over the public
// exponent bits; the multiply result is mask-selected by each bit so the
// operation sequence does not depend on the exponent (bits are public).
fn fe448_inv(a Fe448) Fe448 {
	// p - 2 limbs (little-endian base 2^32).
	pm2 := [u32(0xfffffffd), 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
		0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]
	mut result := fe448_one()
	for t := 447; t >= 0; t-- {
		result = fe448_mul(result, result)
		bit := (pm2[t / 32] >> (t % 32)) & 1
		product := fe448_mul(result, a)
		mask := u32(0) - bit
		for i in 0 .. 14 {
			result.d[i] = (product.d[i] & mask) | (result.d[i] & ~mask)
		}
	}
	return result
}

fn fe448_decode_u(u []u8) Fe448 {
	mut wide := [30]u64{}
	for i in 0 .. 14 {
		wide[i] = u64(u[4 * i]) | (u64(u[4 * i + 1]) << 8) | (u64(u[4 * i + 2]) << 16) | (u64(u[4 * i + 3]) << 24)
	}
	return fe448_reduce(mut wide)
}

// x448_ladder evaluates the RFC 7748 X448 function: scalar `k` (56 bytes,
// clamped internally) times u-coordinate `u` (56 bytes, reduced mod p),
// returning the 56-byte little-endian u-coordinate. Callers MUST reject
// all-zero outputs (small-order points). Input lengths are checked by callers.
fn x448_ladder(k []u8, u []u8) []u8 {
	mut scalar := k.clone()
	defer {
		subtle.zeroize(mut scalar)
	}
	scalar[0] &= 252
	scalar[55] |= 128
	// Scalar bits, little-endian bit t = (scalar[t/8] >> (t%8)) & 1.
	x1 := fe448_decode_u(u)
	mut x2 := fe448_one()
	mut z2 := fe448_zero()
	mut x3 := x1
	mut z3 := fe448_one()
	mut swap := u32(0)
	for t := 447; t >= 0; t-- {
		kt := u32((scalar[t / 8] >> (t % 8)) & 1)
		swap ^= kt
		fe448_cswap(swap, mut x2, mut x3)
		fe448_cswap(swap, mut z2, mut z3)
		swap = kt

		a := fe448_add(x2, z2)
		aa := fe448_mul(a, a)
		b := fe448_sub(x2, z2)
		bb := fe448_mul(b, b)
		e := fe448_sub(aa, bb)
		c := fe448_add(x3, z3)
		d := fe448_sub(x3, z3)
		da := fe448_mul(d, a)
		cb := fe448_mul(c, b)
		x3 = fe448_mul(fe448_add(da, cb), fe448_add(da, cb))
		dacb := fe448_sub(da, cb)
		z3 = fe448_mul(x1, fe448_mul(dacb, dacb))
		x2 = fe448_mul(aa, bb)
		z2 = fe448_mul(e, fe448_add(aa, fe448_mul_small(e, 39081)))
	}
	fe448_cswap(swap, mut x2, mut x3)
	fe448_cswap(swap, mut z2, mut z3)
	result := fe448_mul(x2, fe448_inv(z2))
	mut out := []u8{len: 56}
	for i in 0 .. 14 {
		v := result.d[i]
		out[4 * i] = u8(v & 0xff)
		out[4 * i + 1] = u8((v >> 8) & 0xff)
		out[4 * i + 2] = u8((v >> 16) & 0xff)
		out[4 * i + 3] = u8((v >> 24) & 0xff)
	}
	return out
}
