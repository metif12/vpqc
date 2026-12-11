module hybrid

import crypto.hkdf
import crypto.rand
import crypto.sha256
import crypto.sha3
import vpqc.mlkem
import vpqc.subtle

// x448_key_size is the X448 scalar/u-coordinate length in bytes (56, RFC 7748).
pub const x448_key_size = 56

// x448_mlkem1024_encapsulation_key_size is the hybrid encapsulation key
// length (`ek_mlkem1024 || pk_x448`, 1568 + 56 = 1624 bytes).
pub const x448_mlkem1024_encapsulation_key_size = mlkem.ek_size_1024 + x448_key_size

// x448_mlkem1024_decapsulation_key_size is the hybrid decapsulation key
// length (`dk_mlkem1024 || sk_x448`, 3168 + 56 = 3224 bytes).
pub const x448_mlkem1024_decapsulation_key_size = mlkem.dk_size_1024 + x448_key_size

// x448_mlkem1024_ciphertext_size is the hybrid ciphertext length
// (`ct_mlkem1024 || ct_x448`, 1568 + 56 = 1624 bytes).
pub const x448_mlkem1024_ciphertext_size = mlkem.ct_size_1024 + x448_key_size

// x448_mlkem1024_label is the custom domain-separation label for the vpqc
// X448+MLKEM1024 standalone KEM combiner (22 bytes).
pub const x448_mlkem1024_label = 'vpqc-x448-mlkem1024-v1'

// X448Mlkem1024EncapsulationKey holds a validated X448+MLKEM1024 public
// encapsulation key (`ek_mlkem1024 || pk_x448`, 1624 bytes).
// EXPERIMENTAL / CUSTOM: requires `allow_experimental_unaudited: true`.
pub struct X448Mlkem1024EncapsulationKey {
	mlkem_ek mlkem.EncapsulationKey
	x448_pk  []u8
	raw      []u8
}

// X448Mlkem1024DecapsulationKey holds an X448+MLKEM1024 private
// decapsulation key (`dk_mlkem1024 || sk_x448`, 3224 bytes).
// EXPERIMENTAL / CUSTOM: requires `allow_experimental_unaudited: true`.
pub struct X448Mlkem1024DecapsulationKey {
mut:
	mlkem_dk mlkem.DecapsulationKey
	x448_sk  []u8
	x448_pk  []u8
	raw      []u8
	zeroized bool
}

fn x448_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != x448_key_size {
		return error('hybrid: invalid X448 scalar length ${scalar.len}, expected ${x448_key_size}')
	}
	if subtle.constant_time_is_zero(scalar) == 1 {
		return error('hybrid: X448 scalar cannot be all zeros')
	}
	mut base := []u8{len: x448_key_size}
	base[0] = 5
	return x448_ladder(scalar, base)
}

fn x448_shared(scalar []u8, peer_pk []u8) ![]u8 {
	if scalar.len != x448_key_size {
		return error('hybrid: invalid X448 scalar length ${scalar.len}, expected ${x448_key_size}')
	}
	if peer_pk.len != x448_key_size {
		return error('hybrid: invalid X448 public key length ${peer_pk.len}, expected ${x448_key_size}')
	}
	if subtle.constant_time_is_zero(peer_pk) == 1 {
		return error('hybrid: X448 public key is all zeros')
	}
	ss := x448_ladder(scalar, peer_pk)
	if subtle.constant_time_is_zero(ss) == 1 {
		return error('hybrid: X448 produced an all-zero shared secret (small-order point)')
	}
	return ss
}

fn x448_combine(ss_mlkem []u8, ss_x448 []u8, ct_x448 []u8, pk_x448 []u8, opts CombinerOpts) ![]u8 {
	return match opts.mode {
		.xwing_sha3_256 {
			// Custom vpqc combiner in the X-Wing binding style for the
			// X448+MLKEM1024 suite; this is NOT the X-Wing construction
			// (which is defined for X25519+ML-KEM-768 only).
			mut xwing_in := []u8{cap: ss_mlkem.len + ss_x448.len + ct_x448.len + pk_x448.len +
				x448_mlkem1024_label.len}
			xwing_in << ss_mlkem
			xwing_in << ss_x448
			xwing_in << ct_x448
			xwing_in << pk_x448
			xwing_in << x448_mlkem1024_label.bytes()
			defer {
				subtle.zeroize(mut xwing_in)
			}
			sha3.sum256(xwing_in)
		}
		.sha3_256 {
			mut ikm := []u8{cap: ss_mlkem.len + ss_x448.len}
			ikm << ss_mlkem
			ikm << ss_x448
			defer {
				subtle.zeroize(mut ikm)
			}
			sha3.sum256(ikm)
		}
		.hkdf_sha256 {
			mut ikm := []u8{cap: ss_mlkem.len + ss_x448.len}
			ikm << ss_mlkem
			ikm << ss_x448
			defer {
				subtle.zeroize(mut ikm)
			}
			info := if opts.info.len > 0 { opts.info } else { x448_mlkem1024_label }
			hkdf.key(sha256.new, ikm, opts.salt, info, shared_secret_size)!
		}
	}
}

// bytes returns a copy of the 1624-byte encoded encapsulation key (`ek_mlkem1024 || pk_x448`).
pub fn (ek &X448Mlkem1024EncapsulationKey) bytes() []u8 {
	return ek.raw.clone()
}

// equal compares two encapsulation keys in constant time.
pub fn (ek &X448Mlkem1024EncapsulationKey) equal(other &X448Mlkem1024EncapsulationKey) bool {
	return subtle.constant_time_compare(ek.raw, other.raw) == 1
}

// x448_mlkem1024_encapsulation_key_from_bytes validates and decodes a
// 1624-byte X448+MLKEM1024 encapsulation key.
// Requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_encapsulation_key_from_bytes(raw []u8, opts HybridOpts) !X448Mlkem1024EncapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_encapsulation_key_from_bytes')!
	if raw.len != x448_mlkem1024_encapsulation_key_size {
		return error('hybrid: invalid X448+MLKEM1024 encapsulation key length ${raw.len}, expected ${x448_mlkem1024_encapsulation_key_size}')
	}
	x448_bytes := raw[mlkem.ek_size_1024..x448_mlkem1024_encapsulation_key_size]
	if subtle.constant_time_is_zero(x448_bytes) == 1 {
		return error('hybrid: X448 encapsulation key component is all zeros')
	}
	mlkem_ek := mlkem.encapsulation_key_from_bytes(.ml_kem_1024, raw[..mlkem.ek_size_1024])!
	return X448Mlkem1024EncapsulationKey{
		mlkem_ek: mlkem_ek
		x448_pk:  x448_bytes.clone()
		raw:      raw.clone()
	}
}

// bytes returns a copy of the 3224-byte encoded decapsulation key (`dk_mlkem1024 || sk_x448`).
// Call `subtle.zeroize(mut b)` on the returned slice after serialization.
pub fn (dk &X448Mlkem1024DecapsulationKey) bytes() []u8 {
	return dk.raw.clone()
}

// encapsulation_key derives the matching 1624-byte encapsulation key from `dk`.
pub fn (dk &X448Mlkem1024DecapsulationKey) encapsulation_key() !X448Mlkem1024EncapsulationKey {
	if dk.zeroized {
		return error('hybrid: X448+MLKEM1024 decapsulation key has been zeroized')
	}
	mlkem_ek := dk.mlkem_dk.encapsulation_key()!
	x448_pk := x448_public_from_scalar(dk.x448_sk)!
	mut raw := []u8{cap: x448_mlkem1024_encapsulation_key_size}
	raw << mlkem_ek.bytes()
	raw << x448_pk
	return X448Mlkem1024EncapsulationKey{
		mlkem_ek: mlkem_ek
		x448_pk:  x448_pk
		raw:      raw
	}
}

// zeroize securely wipes both ML-KEM-1024 and X448 private key material.
pub fn (mut dk X448Mlkem1024DecapsulationKey) zeroize() {
	if dk.zeroized {
		return
	}
	dk.mlkem_dk.zeroize()
	subtle.zeroize(mut dk.x448_sk)
	subtle.zeroize(mut dk.x448_pk)
	subtle.zeroize(mut dk.raw)
	dk.zeroized = true
}

// x448_mlkem1024_decapsulation_key_from_bytes validates and decodes a
// 3224-byte X448+MLKEM1024 decapsulation key.
// Requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_decapsulation_key_from_bytes(raw []u8, opts HybridOpts) !X448Mlkem1024DecapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_decapsulation_key_from_bytes')!
	if raw.len != x448_mlkem1024_decapsulation_key_size {
		return error('hybrid: invalid X448+MLKEM1024 decapsulation key length ${raw.len}, expected ${x448_mlkem1024_decapsulation_key_size}')
	}
	mut x448_sk := raw[mlkem.dk_size_1024..x448_mlkem1024_decapsulation_key_size].clone()
	x448_pk := x448_public_from_scalar(x448_sk) or {
		subtle.zeroize(mut x448_sk)
		return err
	}
	mlkem_dk := mlkem.decapsulation_key_from_bytes(.ml_kem_1024, raw[..mlkem.dk_size_1024]) or {
		subtle.zeroize(mut x448_sk)
		return err
	}
	return X448Mlkem1024DecapsulationKey{
		mlkem_dk: mlkem_dk
		x448_sk:  x448_sk
		x448_pk:  x448_pk
		raw:      raw.clone()
	}
}

// x448_mlkem1024_keygen generates a fresh X448+MLKEM1024 hybrid keypair using
// `crypto.rand.bytes`.
// EXPERIMENTAL / CUSTOM: requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_keygen(opts HybridOpts) !(X448Mlkem1024EncapsulationKey, X448Mlkem1024DecapsulationKey) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_keygen')!
	mut d := rand.bytes(mlkem.seed_d_size)!
	mut z := rand.bytes(mlkem.seed_z_size)!
	mut x_sk := rand.bytes(x448_key_size)!
	defer {
		subtle.zeroize(mut d)
		subtle.zeroize(mut z)
		subtle.zeroize(mut x_sk)
	}
	return x448_mlkem1024_keygen_derand(d, z, x_sk, opts)
}

// x448_mlkem1024_keygen_derand deterministically derives an X448+MLKEM1024
// hybrid keypair from ML-KEM-1024 seeds `(d, z)` and a 56-byte X448 scalar
// `x448_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_keygen_derand(d []u8, z []u8, x448_sk []u8, opts HybridOpts) !(X448Mlkem1024EncapsulationKey, X448Mlkem1024DecapsulationKey) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_keygen_derand')!
	if x448_sk.len != x448_key_size {
		return error('hybrid: invalid X448 scalar length ${x448_sk.len}, expected ${x448_key_size}')
	}
	if subtle.constant_time_is_zero(x448_sk) == 1 {
		return error('hybrid: X448 scalar cannot be all zeros')
	}
	mlkem_ek, mlkem_dk := mlkem.keygen_derand(.ml_kem_1024, d, z)!
	x448_pk := x448_public_from_scalar(x448_sk)!

	mut ek_raw := []u8{cap: x448_mlkem1024_encapsulation_key_size}
	ek_raw << mlkem_ek.bytes()
	ek_raw << x448_pk

	mut dk_raw := []u8{cap: x448_mlkem1024_decapsulation_key_size}
	mut mlkem_dk_bytes := mlkem_dk.bytes()
	dk_raw << mlkem_dk_bytes
	dk_raw << x448_sk
	subtle.zeroize(mut mlkem_dk_bytes)

	ek := X448Mlkem1024EncapsulationKey{
		mlkem_ek: mlkem_ek
		x448_pk:  x448_pk
		raw:      ek_raw
	}
	dk := X448Mlkem1024DecapsulationKey{
		mlkem_dk: mlkem_dk
		x448_sk:  x448_sk.clone()
		x448_pk:  x448_pk.clone()
		raw:      dk_raw
	}
	return ek, dk
}

// x448_mlkem1024_encaps generates a 1624-byte ciphertext
// (`ct_mlkem1024 || ct_x448`) and 32-byte hybrid shared secret using
// `crypto.rand.bytes`.
// EXPERIMENTAL / CUSTOM: requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_encaps(ek &X448Mlkem1024EncapsulationKey, opts CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_encaps')!
	mut m := rand.bytes(mlkem.encaps_random_size)!
	mut eph_sk := rand.bytes(x448_key_size)!
	defer {
		subtle.zeroize(mut m)
		subtle.zeroize(mut eph_sk)
	}
	return x448_mlkem1024_encaps_derand(ek, m, eph_sk, opts)
}

// x448_mlkem1024_encaps_derand deterministically performs hybrid
// encapsulation from ML-KEM randomness `m` and ephemeral X448 scalar `eph_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_encaps_derand(ek &X448Mlkem1024EncapsulationKey, m []u8, eph_sk []u8, opts CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_encaps_derand')!
	if eph_sk.len != x448_key_size {
		return error('hybrid: invalid ephemeral X448 scalar length ${eph_sk.len}')
	}
	if subtle.constant_time_is_zero(eph_sk) == 1 {
		return error('hybrid: ephemeral X448 scalar cannot be all zeros')
	}
	if ek.raw.len != x448_mlkem1024_encapsulation_key_size {
		return error('hybrid: invalid X448+MLKEM1024 encapsulation key length ${ek.raw.len}')
	}

	ct_mlkem, mut ss_mlkem := mlkem.encaps_derand(&ek.mlkem_ek, m)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	ct_x448 := x448_public_from_scalar(eph_sk)!
	mut ss_x448 := x448_shared(eph_sk, ek.x448_pk)!
	defer {
		subtle.zeroize(mut ss_x448)
	}

	mut ct := []u8{cap: x448_mlkem1024_ciphertext_size}
	ct << ct_mlkem
	ct << ct_x448

	ss := x448_combine(ss_mlkem, ss_x448, ct_x448, ek.x448_pk, opts)!
	return ct, ss
}

// x448_mlkem1024_decaps decapsulates a 1624-byte hybrid ciphertext
// (`ct_mlkem1024 || ct_x448`) and derives the 32-byte combined shared secret.
// EXPERIMENTAL / CUSTOM: requires `allow_experimental_unaudited: true`.
pub fn x448_mlkem1024_decaps(dk &X448Mlkem1024DecapsulationKey, ciphertext []u8, opts CombinerOpts) ![]u8 {
	require_experimental_kem(opts.allow_experimental_unaudited, 'x448_mlkem1024_decaps')!
	if dk.zeroized {
		return error('hybrid: X448+MLKEM1024 decapsulation key has been zeroized')
	}
	if ciphertext.len != x448_mlkem1024_ciphertext_size {
		return error('hybrid: invalid X448+MLKEM1024 ciphertext length ${ciphertext.len}, expected ${x448_mlkem1024_ciphertext_size}')
	}
	ct_mlkem := ciphertext[..mlkem.ct_size_1024]
	ct_x448 := ciphertext[mlkem.ct_size_1024..x448_mlkem1024_ciphertext_size]

	mut ss_mlkem := mlkem.decaps(&dk.mlkem_dk, ct_mlkem)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	mut ss_x448 := x448_shared(dk.x448_sk, ct_x448)!
	defer {
		subtle.zeroize(mut ss_x448)
	}

	return x448_combine(ss_mlkem, ss_x448, ct_x448, dk.x448_pk, opts)
}
