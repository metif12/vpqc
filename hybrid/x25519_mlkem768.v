module hybrid

import crypto.hkdf
import crypto.rand
import crypto.sha256
import crypto.sha3
import x.crypto.curve25519
import vpqc.mlkem
import vpqc.subtle

// x25519_key_size is the Curve25519 scalar/point length in bytes (32).
pub const x25519_key_size = 32

// encapsulation_key_size is the X25519MLKEM768 encapsulation key length (1184 + 32 = 1216 bytes).
pub const encapsulation_key_size = mlkem.ek_size_768 + x25519_key_size

// decapsulation_key_size is the X25519MLKEM768 decapsulation key length (2400 + 32 = 2432 bytes).
pub const decapsulation_key_size = mlkem.dk_size_768 + x25519_key_size

// ciphertext_size is the X25519MLKEM768 ciphertext length (1088 + 32 = 1120 bytes).
pub const ciphertext_size = mlkem.ct_size_768 + x25519_key_size

// shared_secret_size is the hybrid shared secret length in bytes (32).
pub const shared_secret_size = 32

// default_hkdf_info is the domain-separation label used when CombinerMode.hkdf_sha256 is selected without custom info.
pub const default_hkdf_info = 'vpqc-x25519-mlkem768-v1'

// CombinerMode selects the hybrid shared secret combiner.
pub enum CombinerMode {
	sha3_256
	hkdf_sha256
}

// CombinerOpts configures optional hybrid key-derivation parameters.
@[params]
pub struct CombinerOpts {
pub:
	mode CombinerMode = .sha3_256
	salt []u8
	info string
}

// EncapsulationKey holds a validated X25519MLKEM768 public encapsulation key
// (`ek_mlkem768 || pk_x25519`, 1216 bytes).
pub struct EncapsulationKey {
	mlkem_ek  mlkem.EncapsulationKey
	x25519_pk []u8
	raw       []u8
}

// DecapsulationKey holds an X25519MLKEM768 private decapsulation key
// (`dk_mlkem768 || sk_x25519`, 2432 bytes).
pub struct DecapsulationKey {
mut:
	mlkem_dk  mlkem.DecapsulationKey
	x25519_sk []u8
	raw       []u8
	zeroized  bool
}

const x25519_base_point = [u8(9), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

fn x25519_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != x25519_key_size {
		return error('hybrid: invalid X25519 scalar length ${scalar.len}, expected ${x25519_key_size}')
	}
	mut sk_work := scalar.clone()
	defer {
		subtle.zeroize(mut sk_work)
	}
	return curve25519.x25519(mut sk_work, x25519_base_point)
}

fn x25519_shared(scalar []u8, peer_pk []u8) ![]u8 {
	if scalar.len != x25519_key_size {
		return error('hybrid: invalid X25519 scalar length ${scalar.len}, expected ${x25519_key_size}')
	}
	if peer_pk.len != x25519_key_size {
		return error('hybrid: invalid X25519 public key length ${peer_pk.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(peer_pk) == 1 {
		return error('hybrid: X25519 public key is all zeros')
	}
	mut sk_work := scalar.clone()
	defer {
		subtle.zeroize(mut sk_work)
	}
	ss := curve25519.x25519(mut sk_work, peer_pk)!
	if subtle.constant_time_is_zero(ss) == 1 {
		return error('hybrid: X25519 produced an all-zero shared secret')
	}
	return ss
}

fn combine_shared_secrets(ss_mlkem []u8, ss_x25519 []u8, opts CombinerOpts) ![]u8 {
	mut ikm := []u8{cap: ss_mlkem.len + ss_x25519.len}
	ikm << ss_mlkem
	ikm << ss_x25519
	defer {
		subtle.zeroize(mut ikm)
	}
	return match opts.mode {
		.sha3_256 {
			sha3.sum256(ikm)
		}
		.hkdf_sha256 {
			info := if opts.info.len > 0 { opts.info } else { default_hkdf_info }
			hkdf.key(sha256.new, ikm, opts.salt, info, shared_secret_size)!
		}
	}
}

// bytes returns a copy of the 1216-byte encoded encapsulation key (`ek_mlkem768 || pk_x25519`).
pub fn (ek &EncapsulationKey) bytes() []u8 {
	return ek.raw.clone()
}

// equal compares two encapsulation keys in constant time.
pub fn (ek &EncapsulationKey) equal(other &EncapsulationKey) bool {
	return subtle.constant_time_compare(ek.raw, other.raw) == 1
}

// encapsulation_key_from_bytes validates and decodes a 1216-byte X25519MLKEM768 encapsulation key.
pub fn encapsulation_key_from_bytes(raw []u8) !EncapsulationKey {
	if raw.len != encapsulation_key_size {
		return error('hybrid: invalid encapsulation key length ${raw.len}, expected ${encapsulation_key_size}')
	}
	mlkem_bytes := raw[..mlkem.ek_size_768]
	x25519_bytes := raw[mlkem.ek_size_768..encapsulation_key_size]
	if subtle.constant_time_is_zero(x25519_bytes) == 1 {
		return error('hybrid: X25519 encapsulation key component is all zeros')
	}
	mlkem_ek := mlkem.encapsulation_key_from_bytes(.ml_kem_768, mlkem_bytes)!
	return EncapsulationKey{
		mlkem_ek:  mlkem_ek
		x25519_pk: x25519_bytes.clone()
		raw:       raw.clone()
	}
}

// bytes returns a copy of the 2432-byte encoded decapsulation key (`dk_mlkem768 || sk_x25519`).
// Call `subtle.zeroize(mut b)` on the returned slice after serialization.
pub fn (dk &DecapsulationKey) bytes() []u8 {
	return dk.raw.clone()
}

// encapsulation_key derives the matching 1216-byte encapsulation key from `dk`.
pub fn (dk &DecapsulationKey) encapsulation_key() !EncapsulationKey {
	if dk.zeroized {
		return error('hybrid: decapsulation key has been zeroized')
	}
	mlkem_ek := dk.mlkem_dk.encapsulation_key()!
	x25519_pk := x25519_public_from_scalar(dk.x25519_sk)!
	mut raw := []u8{cap: encapsulation_key_size}
	raw << mlkem_ek.bytes()
	raw << x25519_pk
	return EncapsulationKey{
		mlkem_ek:  mlkem_ek
		x25519_pk: x25519_pk
		raw:       raw
	}
}

// zeroize securely wipes both ML-KEM-768 and X25519 private key material.
pub fn (mut dk DecapsulationKey) zeroize() {
	if dk.zeroized {
		return
	}
	dk.mlkem_dk.zeroize()
	subtle.zeroize(mut dk.x25519_sk)
	subtle.zeroize(mut dk.raw)
	dk.zeroized = true
}

// decapsulation_key_from_bytes validates and decodes a 2432-byte X25519MLKEM768 decapsulation key.
pub fn decapsulation_key_from_bytes(raw []u8) !DecapsulationKey {
	if raw.len != decapsulation_key_size {
		return error('hybrid: invalid decapsulation key length ${raw.len}, expected ${decapsulation_key_size}')
	}
	mlkem_bytes := raw[..mlkem.dk_size_768]
	x25519_sk := raw[mlkem.dk_size_768..decapsulation_key_size].clone()
	if subtle.constant_time_is_zero(x25519_sk) == 1 {
		return error('hybrid: X25519 secret scalar is all zeros')
	}
	mlkem_dk := mlkem.decapsulation_key_from_bytes(.ml_kem_768, mlkem_bytes)!
	return DecapsulationKey{
		mlkem_dk:  mlkem_dk
		x25519_sk: x25519_sk
		raw:       raw.clone()
	}
}

// keygen generates a fresh X25519MLKEM768 hybrid keypair using `crypto.rand.bytes`.
pub fn keygen() !(EncapsulationKey, DecapsulationKey) {
	mut d := rand.bytes(mlkem.seed_d_size)!
	mut z := rand.bytes(mlkem.seed_z_size)!
	mut x_sk := rand.bytes(x25519_key_size)!
	defer {
		subtle.zeroize(mut d)
		subtle.zeroize(mut z)
		subtle.zeroize(mut x_sk)
	}
	return keygen_derand(d, z, x_sk)
}

// keygen_derand deterministically derives an X25519MLKEM768 hybrid keypair from
// ML-KEM-768 seeds `(d, z)` and 32-byte X25519 scalar `x25519_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; production callers
// MUST use `keygen`.
pub fn keygen_derand(d []u8, z []u8, x25519_sk []u8) !(EncapsulationKey, DecapsulationKey) {
	if x25519_sk.len != x25519_key_size {
		return error('hybrid: invalid X25519 scalar length ${x25519_sk.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(x25519_sk) == 1 {
		return error('hybrid: X25519 secret scalar cannot be all zeros')
	}
	mlkem_ek, mlkem_dk := mlkem.keygen_derand(.ml_kem_768, d, z)!
	x25519_pk := x25519_public_from_scalar(x25519_sk)!

	mut ek_raw := []u8{cap: encapsulation_key_size}
	ek_raw << mlkem_ek.bytes()
	ek_raw << x25519_pk

	mut dk_raw := []u8{cap: decapsulation_key_size}
	mut mlkem_dk_bytes := mlkem_dk.bytes()
	dk_raw << mlkem_dk_bytes
	dk_raw << x25519_sk
	subtle.zeroize(mut mlkem_dk_bytes)

	ek := EncapsulationKey{
		mlkem_ek:  mlkem_ek
		x25519_pk: x25519_pk
		raw:       ek_raw
	}
	dk := DecapsulationKey{
		mlkem_dk:  mlkem_dk
		x25519_sk: x25519_sk.clone()
		raw:       dk_raw
	}
	return ek, dk
}

// encaps generates a 1120-byte ciphertext (`ct_mlkem768 || ct_x25519`) and 32-byte hybrid
// shared secret using `crypto.rand.bytes`.
pub fn encaps(ek &EncapsulationKey, opts CombinerOpts) !([]u8, []u8) {
	mut m := rand.bytes(mlkem.encaps_random_size)!
	mut eph_sk := rand.bytes(x25519_key_size)!
	defer {
		subtle.zeroize(mut m)
		subtle.zeroize(mut eph_sk)
	}
	return encaps_derand(ek, m, eph_sk, opts)
}

// encaps_derand deterministically performs hybrid encapsulation from ML-KEM randomness `m`
// and ephemeral X25519 scalar `eph_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; production callers
// MUST use `encaps`.
pub fn encaps_derand(ek &EncapsulationKey, m []u8, eph_sk []u8, opts CombinerOpts) !([]u8, []u8) {
	if eph_sk.len != x25519_key_size {
		return error('hybrid: invalid ephemeral X25519 scalar length ${eph_sk.len}')
	}
	if subtle.constant_time_is_zero(eph_sk) == 1 {
		return error('hybrid: ephemeral X25519 scalar cannot be all zeros')
	}
	if ek.raw.len != encapsulation_key_size {
		return error('hybrid: invalid encapsulation key length ${ek.raw.len}')
	}

	ct_mlkem, mut ss_mlkem := mlkem.encaps_derand(&ek.mlkem_ek, m)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	ct_x25519 := x25519_public_from_scalar(eph_sk)!
	mut ss_x25519 := x25519_shared(eph_sk, ek.x25519_pk)!
	defer {
		subtle.zeroize(mut ss_x25519)
	}

	mut ct := []u8{cap: ciphertext_size}
	ct << ct_mlkem
	ct << ct_x25519

	ss := combine_shared_secrets(ss_mlkem, ss_x25519, opts)!
	return ct, ss
}

// decaps decapsulates a 1120-byte hybrid ciphertext (`ct_mlkem768 || ct_x25519`) and derives
// the 32-byte combined shared secret.
pub fn decaps(dk &DecapsulationKey, ciphertext []u8, opts CombinerOpts) ![]u8 {
	if dk.zeroized {
		return error('hybrid: decapsulation key has been zeroized')
	}
	if ciphertext.len != ciphertext_size {
		return error('hybrid: invalid ciphertext length ${ciphertext.len}, expected ${ciphertext_size}')
	}
	ct_mlkem := ciphertext[..mlkem.ct_size_768]
	ct_x25519 := ciphertext[mlkem.ct_size_768..ciphertext_size]

	mut ss_mlkem := mlkem.decaps(&dk.mlkem_dk, ct_mlkem)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	mut ss_x25519 := x25519_shared(dk.x25519_sk, ct_x25519)!
	defer {
		subtle.zeroize(mut ss_x25519)
	}

	return combine_shared_secrets(ss_mlkem, ss_x25519, opts)
}
