module hybrid

import crypto.ecdsa
import crypto.hkdf
import crypto.rand
import crypto.sha256
import crypto.sha3
import vpqc.mlkem
import vpqc.subtle

// secp256r1_mlkem768_tls_named_group is the TLS 1.3 hybrid group code point
// (0x11eb) for SecP256r1MLKEM768 per draft-ietf-tls-hybrid-design.
pub const secp256r1_mlkem768_tls_named_group = u16(0x11eb)

// secp256r1_public_key_size is the uncompressed P-256 point length in bytes (65).
pub const secp256r1_public_key_size = 65

// secp256r1_private_key_size is the P-256 private scalar length in bytes (32).
pub const secp256r1_private_key_size = 32

// secp256r1_mlkem768_encapsulation_key_size is the hybrid encapsulation key
// length (`ek_mlkem768 || pk_p256`, 1184 + 65 = 1249 bytes).
pub const secp256r1_mlkem768_encapsulation_key_size = mlkem.ek_size_768 + secp256r1_public_key_size

// secp256r1_mlkem768_decapsulation_key_size is the hybrid decapsulation key
// length (`dk_mlkem768 || sk_p256`, 2400 + 32 = 2432 bytes).
pub const secp256r1_mlkem768_decapsulation_key_size = mlkem.dk_size_768 + secp256r1_private_key_size

// secp256r1_mlkem768_ciphertext_size is the hybrid ciphertext length
// (`ct_mlkem768 || ct_p256`, 1088 + 65 = 1153 bytes).
pub const secp256r1_mlkem768_ciphertext_size = mlkem.ct_size_768 + secp256r1_public_key_size

// secp256r1_mlkem768_label is the custom domain-separation label for the
// vpqc SecP256r1MLKEM768 standalone KEM combiner (25 bytes).
pub const secp256r1_mlkem768_label = 'vpqc-secp256r1-mlkem768-v1'

// SecP256r1Mlkem768EncapsulationKey holds a validated SecP256r1MLKEM768 public
// encapsulation key (`ek_mlkem768 || pk_p256`, 1249 bytes).
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub struct SecP256r1Mlkem768EncapsulationKey {
	mlkem_ek mlkem.EncapsulationKey
	p256_pk  []u8
	raw      []u8
}

// SecP256r1Mlkem768DecapsulationKey holds a SecP256r1MLKEM768 private
// decapsulation key (`dk_mlkem768 || sk_p256`, 2432 bytes).
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub struct SecP256r1Mlkem768DecapsulationKey {
mut:
	mlkem_dk mlkem.DecapsulationKey
	p256_sk  []u8
	p256_pk  []u8
	raw      []u8
	zeroized bool
}

fn p256_options() ecdsa.CurveOptions {
	return ecdsa.CurveOptions{
		nid:        .prime256v1
		fixed_size: true
	}
}

fn p256_priv_from_scalar(scalar []u8) !ecdsa.PrivateKey {
	if scalar.len != secp256r1_private_key_size {
		return error('hybrid: invalid P-256 scalar length ${scalar.len}, expected ${secp256r1_private_key_size}')
	}
	if subtle.constant_time_is_zero(scalar) == 1 {
		return error('hybrid: P-256 scalar cannot be all zeros')
	}
	// `new_key_from_seed` range-checks the scalar to [1, n-1] for prime256v1.
	return ecdsa.new_key_from_seed(scalar, p256_options())!
}

fn p256_public_from_scalar(scalar []u8) ![]u8 {
	priv := p256_priv_from_scalar(scalar)!
	defer {
		priv.free()
	}
	pubkey := priv.public_key()!
	defer {
		pubkey.free()
	}
	return pubkey.uncompressed_bytes()!
}

fn p256_peer_public(peer_pk []u8) !ecdsa.PublicKey {
	if peer_pk.len != secp256r1_public_key_size {
		return error('hybrid: invalid P-256 public key length ${peer_pk.len}, expected ${secp256r1_public_key_size}')
	}
	if subtle.constant_time_is_zero(peer_pk) == 1 {
		return error('hybrid: P-256 public key is all zeros')
	}
	// `from_uncompressed_bytes` validates the point is on the P-256 curve.
	return ecdsa.PublicKey.from_uncompressed_bytes(peer_pk, p256_options())!
}

fn p256_shared(scalar []u8, peer_pk []u8) ![]u8 {
	priv := p256_priv_from_scalar(scalar)!
	defer {
		priv.free()
	}
	peer := p256_peer_public(peer_pk)!
	defer {
		peer.free()
	}
	return priv.derive_shared_secret(peer)!
}

fn secp256_combine(ss_mlkem []u8, ss_p256 []u8, ct_p256 []u8, pk_p256 []u8, opts CombinerOpts) ![]u8 {
	return match opts.mode {
		.xwing_sha3_256 {
			// Custom vpqc adaptation of the X-Wing binding formula to the
			// P-256 suite; this is NOT the X-Wing construction itself.
			mut xwing_in := []u8{cap: ss_mlkem.len + ss_p256.len + ct_p256.len + pk_p256.len +
				secp256r1_mlkem768_label.len}
			xwing_in << ss_mlkem
			xwing_in << ss_p256
			xwing_in << ct_p256
			xwing_in << pk_p256
			xwing_in << secp256r1_mlkem768_label.bytes()
			defer {
				subtle.zeroize(mut xwing_in)
			}
			sha3.sum256(xwing_in)
		}
		.sha3_256 {
			mut ikm := []u8{cap: ss_mlkem.len + ss_p256.len}
			ikm << ss_mlkem
			ikm << ss_p256
			defer {
				subtle.zeroize(mut ikm)
			}
			sha3.sum256(ikm)
		}
		.hkdf_sha256 {
			mut ikm := []u8{cap: ss_mlkem.len + ss_p256.len}
			ikm << ss_mlkem
			ikm << ss_p256
			defer {
				subtle.zeroize(mut ikm)
			}
			info := if opts.info.len > 0 { opts.info } else { secp256r1_mlkem768_label }
			hkdf.key(sha256.new, ikm, opts.salt, info, shared_secret_size)!
		}
	}
}

// bytes returns a copy of the 1249-byte encoded encapsulation key (`ek_mlkem768 || pk_p256`).
pub fn (ek &SecP256r1Mlkem768EncapsulationKey) bytes() []u8 {
	return ek.raw.clone()
}

// equal compares two encapsulation keys in constant time.
pub fn (ek &SecP256r1Mlkem768EncapsulationKey) equal(other &SecP256r1Mlkem768EncapsulationKey) bool {
	return subtle.constant_time_compare(ek.raw, other.raw) == 1
}

// secp256r1_mlkem768_encapsulation_key_from_bytes validates and decodes a
// 1249-byte SecP256r1MLKEM768 encapsulation key, including P-256 point
// validation. Requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encapsulation_key_from_bytes(raw []u8, opts HybridOpts) !SecP256r1Mlkem768EncapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encapsulation_key_from_bytes')!
	if raw.len != secp256r1_mlkem768_encapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 encapsulation key length ${raw.len}, expected ${secp256r1_mlkem768_encapsulation_key_size}')
	}
	p256_bytes := raw[mlkem.ek_size_768..secp256r1_mlkem768_encapsulation_key_size]
	peer := p256_peer_public(p256_bytes)!
	peer.free()
	mlkem_ek := mlkem.encapsulation_key_from_bytes(.ml_kem_768, raw[..mlkem.ek_size_768])!
	return SecP256r1Mlkem768EncapsulationKey{
		mlkem_ek: mlkem_ek
		p256_pk:  p256_bytes.clone()
		raw:      raw.clone()
	}
}

// bytes returns a copy of the 2432-byte encoded decapsulation key (`dk_mlkem768 || sk_p256`).
// Call `subtle.zeroize(mut b)` on the returned slice after serialization.
pub fn (dk &SecP256r1Mlkem768DecapsulationKey) bytes() []u8 {
	return dk.raw.clone()
}

// encapsulation_key derives the matching 1249-byte encapsulation key from `dk`.
pub fn (dk &SecP256r1Mlkem768DecapsulationKey) encapsulation_key() !SecP256r1Mlkem768EncapsulationKey {
	if dk.zeroized {
		return error('hybrid: SecP256r1MLKEM768 decapsulation key has been zeroized')
	}
	mlkem_ek := dk.mlkem_dk.encapsulation_key()!
	p256_pk := p256_public_from_scalar(dk.p256_sk)!
	mut raw := []u8{cap: secp256r1_mlkem768_encapsulation_key_size}
	raw << mlkem_ek.bytes()
	raw << p256_pk
	return SecP256r1Mlkem768EncapsulationKey{
		mlkem_ek: mlkem_ek
		p256_pk:  p256_pk
		raw:      raw
	}
}

// zeroize securely wipes both ML-KEM-768 and P-256 private key material.
pub fn (mut dk SecP256r1Mlkem768DecapsulationKey) zeroize() {
	if dk.zeroized {
		return
	}
	dk.mlkem_dk.zeroize()
	subtle.zeroize(mut dk.p256_sk)
	subtle.zeroize(mut dk.p256_pk)
	subtle.zeroize(mut dk.raw)
	dk.zeroized = true
}

// secp256r1_mlkem768_decapsulation_key_from_bytes validates and decodes a
// 2432-byte SecP256r1MLKEM768 decapsulation key. The P-256 scalar is
// range-checked to [1, n-1]. Requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_decapsulation_key_from_bytes(raw []u8, opts HybridOpts) !SecP256r1Mlkem768DecapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_decapsulation_key_from_bytes')!
	if raw.len != secp256r1_mlkem768_decapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 decapsulation key length ${raw.len}, expected ${secp256r1_mlkem768_decapsulation_key_size}')
	}
	p256_sk := raw[mlkem.dk_size_768..secp256r1_mlkem768_decapsulation_key_size].clone()
	p256_pk := p256_public_from_scalar(p256_sk)!
	mlkem_dk := mlkem.decapsulation_key_from_bytes(.ml_kem_768, raw[..mlkem.dk_size_768])!
	return SecP256r1Mlkem768DecapsulationKey{
		mlkem_dk: mlkem_dk
		p256_sk:  p256_sk
		p256_pk:  p256_pk
		raw:      raw.clone()
	}
}

// secp256r1_mlkem768_keygen generates a fresh SecP256r1MLKEM768 hybrid keypair
// using `crypto.rand.bytes`.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_keygen(opts HybridOpts) !(SecP256r1Mlkem768EncapsulationKey, SecP256r1Mlkem768DecapsulationKey) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_keygen')!
	mut d := rand.bytes(mlkem.seed_d_size)!
	mut z := rand.bytes(mlkem.seed_z_size)!
	defer {
		subtle.zeroize(mut d)
		subtle.zeroize(mut z)
	}
	// Retry on the negligible chance a random scalar falls outside [1, n-1].
	for _ in 0 .. 4 {
		mut p256_sk := rand.bytes(secp256r1_private_key_size)!
		ek, dk := secp256r1_mlkem768_keygen_derand(d, z, p256_sk,
			allow_experimental_unaudited: true
		) or {
			subtle.zeroize(mut p256_sk)
			continue
		}
		subtle.zeroize(mut p256_sk)
		return ek, dk
	}
	return error('hybrid: failed to draw a valid P-256 scalar for SecP256r1MLKEM768 keygen')
}

// secp256r1_mlkem768_keygen_derand deterministically derives a
// SecP256r1MLKEM768 hybrid keypair from ML-KEM-768 seeds `(d, z)` and a
// 32-byte P-256 scalar `p256_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_keygen_derand(d []u8, z []u8, p256_sk []u8, opts HybridOpts) !(SecP256r1Mlkem768EncapsulationKey, SecP256r1Mlkem768DecapsulationKey) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_keygen_derand')!
	p256_pk := p256_public_from_scalar(p256_sk)!
	mlkem_ek, mlkem_dk := mlkem.keygen_derand(.ml_kem_768, d, z)!

	mut ek_raw := []u8{cap: secp256r1_mlkem768_encapsulation_key_size}
	ek_raw << mlkem_ek.bytes()
	ek_raw << p256_pk

	mut dk_raw := []u8{cap: secp256r1_mlkem768_decapsulation_key_size}
	mut mlkem_dk_bytes := mlkem_dk.bytes()
	dk_raw << mlkem_dk_bytes
	dk_raw << p256_sk
	subtle.zeroize(mut mlkem_dk_bytes)

	ek := SecP256r1Mlkem768EncapsulationKey{
		mlkem_ek: mlkem_ek
		p256_pk:  p256_pk
		raw:      ek_raw
	}
	dk := SecP256r1Mlkem768DecapsulationKey{
		mlkem_dk: mlkem_dk
		p256_sk:  p256_sk.clone()
		p256_pk:  p256_pk.clone()
		raw:      dk_raw
	}
	return ek, dk
}

// secp256r1_mlkem768_encaps generates a 1153-byte ciphertext
// (`ct_mlkem768 || ct_p256`) and 32-byte hybrid shared secret using
// `crypto.rand.bytes`.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encaps(ek &SecP256r1Mlkem768EncapsulationKey, opts CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encaps')!
	mut m := rand.bytes(mlkem.encaps_random_size)!
	mut eph_sk := rand.bytes(secp256r1_private_key_size)!
	defer {
		subtle.zeroize(mut m)
		subtle.zeroize(mut eph_sk)
	}
	// Retry on the negligible chance a random ephemeral scalar is out of range.
	for _ in 0 .. 4 {
		ct, ss := secp256r1_mlkem768_encaps_derand(ek, m, eph_sk,
			allow_experimental_unaudited: true
			mode:                         opts.mode
			salt:                         opts.salt
			info:                         opts.info
		) or {
			mut fresh := rand.bytes(secp256r1_private_key_size)!
			subtle.zeroize(mut eph_sk)
			eph_sk = fresh.clone()
			subtle.zeroize(mut fresh)
			continue
		}
		return ct, ss
	}
	return error('hybrid: failed to draw a valid P-256 ephemeral scalar for SecP256r1MLKEM768 encaps')
}

// secp256r1_mlkem768_encaps_derand deterministically performs hybrid
// encapsulation from ML-KEM randomness `m` and ephemeral P-256 scalar `eph_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encaps_derand(ek &SecP256r1Mlkem768EncapsulationKey, m []u8, eph_sk []u8, opts CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encaps_derand')!
	if ek.raw.len != secp256r1_mlkem768_encapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 encapsulation key length ${ek.raw.len}')
	}
	ct_mlkem, mut ss_mlkem := mlkem.encaps_derand(&ek.mlkem_ek, m)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	ct_p256 := p256_public_from_scalar(eph_sk)!
	mut ss_p256 := p256_shared(eph_sk, ek.p256_pk)!
	defer {
		subtle.zeroize(mut ss_p256)
	}

	mut ct := []u8{cap: secp256r1_mlkem768_ciphertext_size}
	ct << ct_mlkem
	ct << ct_p256

	ss := secp256_combine(ss_mlkem, ss_p256, ct_p256, ek.p256_pk, opts)!
	return ct, ss
}

// secp256r1_mlkem768_decaps decapsulates a 1153-byte hybrid ciphertext
// (`ct_mlkem768 || ct_p256`) and derives the 32-byte combined shared secret.
// An off-curve or malformed P-256 ciphertext point is rejected with an error.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_decaps(dk &SecP256r1Mlkem768DecapsulationKey, ciphertext []u8, opts CombinerOpts) ![]u8 {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_decaps')!
	if dk.zeroized {
		return error('hybrid: SecP256r1MLKEM768 decapsulation key has been zeroized')
	}
	if ciphertext.len != secp256r1_mlkem768_ciphertext_size {
		return error('hybrid: invalid SecP256r1MLKEM768 ciphertext length ${ciphertext.len}, expected ${secp256r1_mlkem768_ciphertext_size}')
	}
	ct_mlkem := ciphertext[..mlkem.ct_size_768]
	ct_p256 := ciphertext[mlkem.ct_size_768..secp256r1_mlkem768_ciphertext_size]

	mut ss_mlkem := mlkem.decaps(&dk.mlkem_dk, ct_mlkem)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}
	mut ss_p256 := p256_shared(dk.p256_sk, ct_p256)!
	defer {
		subtle.zeroize(mut ss_p256)
	}

	return secp256_combine(ss_mlkem, ss_p256, ct_p256, dk.p256_pk, opts)
}
