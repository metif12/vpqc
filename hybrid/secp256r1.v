module hybrid

// Pure-V secp256r1 (P-256) field arithmetic and ECDH scalar multiplication.
//
// Radix-2^32 limbs modulo p = 2^256 - 2^224 + 2^192 + 2^96 - 1, reduced by
// folding limbs at or above 2^256 via 2^256 == 2^224 - 2^192 - 2^96 + 1
// (mod p) with signed limb coefficients. Scalar multiplication uses
// Jacobian coordinates with a double-and-add-always ladder over all 256
// scalar bits; the add step's exceptional cases (R = infinity, R = P,
// R = -P) are corrected with branchless mask selects, and `fe256_reduce`
// executes fixed unconditional folding passes without secret-dependent
// branches (formal `dudect` / side-channel verification is still pending).
// This replaces the previous stdlib `crypto.ecdsa` backend dependency
// (C-backed in current V) so the SecP256r1MLKEM768 profile is pure-V like
// the rest of vpqc. Internal to the `hybrid` package; not a general-purpose
// P-256 API.

const fe256_prime_limbs = [u32(0xffffffff), 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000,
	0x00000001, 0xffffffff]

const fe256_order_limbs = [u32(0xfc632551), 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff,
	0x00000000, 0xffffffff]

const fe256_curve_b_limbs = [u32(0x27d2604b), 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0, 0x769886bc,
	0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8]

struct Fe256 {
mut:
	d [8]u32
}

fn fe256_zero() Fe256 {
	return Fe256{}
}

fn fe256_one() Fe256 {
	mut r := Fe256{}
	r.d[0] = 1
	return r
}

fn fe256_from_limbs(l []u32) Fe256 {
	mut r := Fe256{}
	for i in 0 .. 8 {
		r.d[i] = l[i]
	}
	return r
}

// fe256_reduce folds a wide signed-limb value (base 2^32, 16 limbs) modulo
// p using a fixed, unconditional number of folding passes (avoiding
// secret-dependent branches; formal `dudect` side-channel verification is
// still pending), normalizes carries, and applies a branchless conditional
// subtraction.
fn fe256_reduce(mut x [16]i64) Fe256 {
	for i := 15; i >= 8; i-- {
		v := x[i]
		x[i] = 0
		x[i - 1] += v
		x[i - 2] -= v
		x[i - 5] -= v
		x[i - 8] += v
	}
	for _ in 0 .. 6 {
		for i in 0 .. 8 {
			carry := x[i] >> 32
			x[i] &= 0xffffffff
			x[i + 1] += carry
		}
		v := x[8]
		x[8] = 0
		x[7] += v
		x[6] -= v
		x[3] -= v
		x[0] += v
	}
	mut r := Fe256{}
	for i in 0 .. 8 {
		r.d[i] = u32(x[i] & 0xffffffff)
	}
	// Branchless conditional subtraction of p (subtract iff r >= p).
	mut borrow := u64(0)
	for i in 0 .. 8 {
		diff := u64(r.d[i]) - u64(fe256_prime_limbs[i]) - borrow
		borrow = (diff >> 63) & 1
	}
	mask := u64(0) - (u64(1) - borrow)
	mut b2 := u64(0)
	for i in 0 .. 8 {
		sub := u64(fe256_prime_limbs[i]) & mask
		diff := u64(r.d[i]) - sub - b2
		b2 = (diff >> 63) & 1
		r.d[i] = u32(diff & 0xffffffff)
	}
	return r
}

fn fe256_add(a Fe256, b Fe256) Fe256 {
	mut wide := [16]i64{}
	for i in 0 .. 8 {
		wide[i] = i64(a.d[i]) + i64(b.d[i])
	}
	return fe256_reduce(mut wide)
}

fn fe256_sub(a Fe256, b Fe256) Fe256 {
	mut wide := [16]i64{}
	mut carry := i64(0)
	for i in 0 .. 8 {
		acc := i64(a.d[i]) - i64(b.d[i]) + carry
		wide[i] = acc & 0xffffffff
		carry = acc >> 32
	}
	wide[8] = carry
	return fe256_reduce(mut wide)
}

fn fe256_mul(a Fe256, b Fe256) Fe256 {
	mut prod := [16]u64{}
	for i in 0 .. 8 {
		mut carry := u128(0)
		for j in 0 .. 8 {
			acc := u128(prod[i + j]) + u128(a.d[i]) * u128(b.d[j]) + carry
			prod[i + j] = u64(acc & 0xffffffff)
			carry = acc >> 32
		}
		prod[i + 8] = u64(carry)
	}
	mut wide := [16]i64{}
	for i in 0 .. 16 {
		wide[i] = i64(prod[i])
	}
	return fe256_reduce(mut wide)
}

fn fe256_mul_small(a Fe256, m u32) Fe256 {
	mut wide := [16]i64{}
	mut carry := i64(0)
	for i in 0 .. 8 {
		acc := i64(a.d[i]) * i64(m) + carry
		wide[i] = acc & 0xffffffff
		carry = acc >> 32
	}
	wide[8] = carry
	return fe256_reduce(mut wide)
}

fn fe256_neg(a Fe256) Fe256 {
	return fe256_sub(fe256_zero(), a)
}

// fe256_is_zero returns 1 iff a == 0, computed branchlessly.
fn fe256_is_zero(a Fe256) u32 {
	mut t := u64(0)
	for i in 0 .. 8 {
		t |= u64(a.d[i])
	}
	t |= t >> 16
	t |= t >> 8
	t |= t >> 4
	t |= t >> 2
	t |= t >> 1
	return u32(1) - u32(t & 1)
}

// fe256_inv computes a^(p-2); the multiply is mask-selected by the public
// exponent bits. inv(0) = 0 (only reachable for invalid inputs guarded by
// callers).
fn fe256_inv(a Fe256) Fe256 {
	pm2 := [u32(0xfffffffd), 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001,
		0xffffffff]
	mut result := fe256_one()
	for t := 255; t >= 0; t-- {
		result = fe256_mul(result, result)
		bit := (pm2[t / 32] >> (t % 32)) & 1
		product := fe256_mul(result, a)
		mask := u32(0) - bit
		for i in 0 .. 8 {
			result.d[i] = (product.d[i] & mask) | (result.d[i] & ~mask)
		}
	}
	return result
}

fn fe256_from_be(bytes []u8) Fe256 {
	mut r := Fe256{}
	for i in 0 .. 8 {
		byte_idx := 31 - (4 * i)
		r.d[i] = (u32(bytes[byte_idx - 3]) << 24) | (u32(bytes[byte_idx - 2]) << 16) | (u32(bytes[byte_idx - 1]) << 8) | u32(bytes[byte_idx])
	}
	return r
}

fn fe256_to_be(a Fe256) []u8 {
	mut out := []u8{len: 32}
	for i in 0 .. 8 {
		byte_idx := 31 - (4 * i)
		v := a.d[i]
		out[byte_idx - 3] = u8(v >> 24)
		out[byte_idx - 2] = u8((v >> 16) & 0xff)
		out[byte_idx - 1] = u8((v >> 8) & 0xff)
		out[byte_idx] = u8(v & 0xff)
	}
	return out
}

// fe256_limbs_lt returns 1 iff little-endian limbs a < b (borrow chain).
fn fe256_limbs_lt(a []u32, b []u32) u32 {
	mut borrow := u64(0)
	for i in 0 .. 8 {
		diff := u64(a[i]) - u64(b[i]) - borrow
		borrow = (diff >> 63) & 1
	}
	return u32(borrow)
}

struct Jac256 {
mut:
	x Fe256
	y Fe256
	z Fe256
}

fn jac256_infinity() Jac256 {
	mut r := Jac256{
		x: fe256_zero()
		y: fe256_one()
		z: fe256_zero()
	}
	return r
}

fn jac256_double(p Jac256) Jac256 {
	delta := fe256_mul(p.z, p.z)
	gamma := fe256_mul(p.y, p.y)
	beta := fe256_mul(p.x, gamma)
	alpha := fe256_mul_small(fe256_mul(fe256_sub(p.x, delta), fe256_add(p.x, delta)), 3)
	x3 := fe256_sub(fe256_mul(alpha, alpha), fe256_mul_small(beta, 8))
	yz := fe256_add(p.y, p.z)
	z3 := fe256_sub(fe256_sub(fe256_mul(yz, yz), gamma), delta)
	y3 := fe256_sub(fe256_mul(alpha, fe256_sub(fe256_mul_small(beta, 4), x3)),
		fe256_mul_small(fe256_mul(gamma, gamma), 8))
	return Jac256{
		x: x3
		y: y3
		z: z3
	}
}

// jac256_add computes p + q (Jacobian) and reports the exceptional-case
// flags (p is infinity / p == q / p == -q) as 0/1 integers for the caller's
// branchless correction.
fn jac256_add(p Jac256, q Jac256) (Jac256, u32, u32, u32) {
	z1z1 := fe256_mul(p.z, p.z)
	z2z2 := fe256_mul(q.z, q.z)
	u1 := fe256_mul(p.x, z2z2)
	u2 := fe256_mul(q.x, z1z1)
	s1 := fe256_mul(p.y, fe256_mul(q.z, z2z2))
	s2 := fe256_mul(q.y, fe256_mul(p.z, z1z1))
	h := fe256_sub(u2, u1)
	two_h := fe256_add(h, h)
	i_val := fe256_mul(two_h, two_h)
	j_val := fe256_mul(h, i_val)
	r_val := fe256_add(fe256_sub(s2, s1), fe256_sub(s2, s1))
	v_val := fe256_mul(u1, i_val)
	x3 := fe256_sub(fe256_sub(fe256_mul(r_val, r_val), j_val), fe256_add(v_val, v_val))
	y3 := fe256_sub(fe256_mul(r_val, fe256_sub(v_val, x3)), fe256_mul_small(fe256_mul(s1, j_val), 2))
	zsum := fe256_add(p.z, q.z)
	z3 := fe256_mul(fe256_sub(fe256_sub(fe256_mul(zsum, zsum), z1z1), z2z2), h)
	result := Jac256{
		x: x3
		y: y3
		z: z3
	}
	return result, fe256_is_zero(p.z), fe256_is_zero(h), fe256_is_zero(r_val)
}

fn jac256_select(cond u32, a Jac256, b Jac256) Jac256 {
	mask := u32(0) - cond
	mut r := Jac256{}
	for i in 0 .. 8 {
		r.x.d[i] = (a.x.d[i] & mask) | (b.x.d[i] & ~mask)
		r.y.d[i] = (a.y.d[i] & mask) | (b.y.d[i] & ~mask)
		r.z.d[i] = (a.z.d[i] & mask) | (b.z.d[i] & ~mask)
	}
	return r
}

// jac256_scalar_mul computes scalar * point (affine input) in Jacobian
// coordinates. The scalar is a [0, n) integer given as 32 big-endian bytes;
// all 256 bits are processed with identical operations plus branchless
// exceptional-case correction in the always-added step.
fn jac256_scalar_mul(scalar []u8, px Fe256, py Fe256) Jac256 {
	point := Jac256{
		x: px
		y: py
		z: fe256_one()
	}
	dbl_point := jac256_double(point)
	mut r := jac256_infinity()
	for t := 255; t >= 0; t-- {
		r = jac256_double(r)
		sum, z1_is_zero, h_is_zero, r_is_zero := jac256_add(r, point)
		eq_case := h_is_zero & r_is_zero
		mut desired := jac256_select(eq_case, dbl_point, sum)
		desired = jac256_select(z1_is_zero, point, desired)
		bit := u32((scalar[31 - t / 8] >> (t % 8)) & 1)
		r = jac256_select(bit, desired, r)
	}
	return r
}

fn jac256_to_affine(p Jac256) (Fe256, Fe256, bool) {
	if fe256_is_zero(p.z) == 1 {
		return p.x, p.y, false
	}
	zi := fe256_inv(p.z)
	zi2 := fe256_mul(zi, zi)
	zi3 := fe256_mul(zi2, zi)
	return fe256_mul(p.x, zi2), fe256_mul(p.y, zi3), true
}

fn fe256_generator() (Fe256, Fe256) {
	gx := fe256_from_limbs([u32(0xd898c296), 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2,
		0xf8bce6e5, 0xe12c4247, 0x6b17d1f2])
	gy := fe256_from_limbs([u32(0x37bf51f5), 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16,
		0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2])
	return gx, gy
}

// secp256_scalar_valid reports whether the 32-byte big-endian scalar is in
// [1, n-1] (nonzero and below the curve order).
fn secp256_scalar_valid(scalar []u8) bool {
	if scalar.len != 32 {
		return false
	}
	limbs := fe256_from_be(scalar)
	if fe256_is_zero(limbs) == 1 {
		return false
	}
	return fe256_limbs_lt(limbs.d, fe256_order_limbs) == 1
}

// secp256_public_from_scalar returns the uncompressed public point
// (0x04 || x || y, 65 bytes) for a P-256 scalar in [1, n-1].
fn secp256_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != 32 {
		return error('hybrid: invalid P-256 scalar length ${scalar.len}, expected 32')
	}
	if !secp256_scalar_valid(scalar) {
		return error('hybrid: P-256 scalar is zero or >= curve order')
	}
	gx, gy := fe256_generator()
	x, y, ok := jac256_to_affine(jac256_scalar_mul(scalar, gx, gy))
	if !ok {
		return error('hybrid: P-256 public key computation produced the point at infinity')
	}
	mut out := []u8{cap: 65}
	out << u8(0x04)
	out << fe256_to_be(x)
	out << fe256_to_be(y)
	return out
}

// secp256_peer_point validates an uncompressed P-256 peer point (prefix,
// coordinates < p, on-curve) and returns its affine coordinates.
fn secp256_peer_point(peer_pk []u8) !(Fe256, Fe256) {
	if peer_pk.len != 65 {
		return error('hybrid: invalid P-256 public key length ${peer_pk.len}, expected 65')
	}
	if peer_pk[0] != 0x04 {
		return error('hybrid: P-256 public key must be an uncompressed point')
	}
	px := fe256_from_be(peer_pk[1..33])
	py := fe256_from_be(peer_pk[33..65])
	if fe256_limbs_lt(px.d, fe256_prime_limbs) != 1 || fe256_limbs_lt(py.d, fe256_prime_limbs) != 1 {
		return error('hybrid: P-256 public key coordinates must be < p')
	}
	// On-curve check: y^2 == x^3 - 3x + b (mod p).
	y2 := fe256_mul(py, py)
	x3 := fe256_mul(fe256_mul(px, px), px)
	rhs := fe256_add(fe256_sub(x3, fe256_mul_small(px, 3)), fe256_from_limbs(fe256_curve_b_limbs))
	if fe256_is_zero(fe256_sub(y2, rhs)) != 1 {
		return error('hybrid: P-256 public key point is not on the curve')
	}
	return px, py
}

// secp256_shared_secret computes ECDH: scalar * peer point, returning the
// 32-byte big-endian X-coordinate. The peer point must be an uncompressed
// encoding with coordinates < p satisfying the curve equation.
fn secp256_shared_secret(scalar []u8, peer_pk []u8) ![]u8 {
	if scalar.len != 32 {
		return error('hybrid: invalid P-256 scalar length ${scalar.len}, expected 32')
	}
	if !secp256_scalar_valid(scalar) {
		return error('hybrid: P-256 scalar is zero or >= curve order')
	}
	px, py := secp256_peer_point(peer_pk)!
	x, _, ok := jac256_to_affine(jac256_scalar_mul(scalar, px, py))
	if !ok {
		return error('hybrid: P-256 ECDH produced the point at infinity')
	}
	return fe256_to_be(x)
}
