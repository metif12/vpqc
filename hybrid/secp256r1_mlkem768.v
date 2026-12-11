module hybrid

import crypto.hkdf
import crypto.rand
import crypto.sha256
import crypto.sha3
import vpqc.mlkem
import vpqc.subtle

// secp256r1_mlkem768_tls_named_group is the TLS 1.3 hybrid group code point
// (0x11eb) for SecP256r1MLKEM768 per draft-ietf-tls-ecdhe-mlkem / RFC 10024.
pub const secp256r1_mlkem768_tls_named_group = u16(0x11eb)

// secp256r1_public_key_size is the uncompressed P-256 point length in bytes (65).
pub const secp256r1_public_key_size = 65

// secp256r1_private_key_size is the P-256 private scalar length in bytes (32).
pub const secp256r1_private_key_size = 32

// secp256r1_mlkem768_encapsulation_key_size is the hybrid encapsulation key
// length (`pk_p256 || ek_mlkem768`, 65 + 1184 = 1249 bytes).
pub const secp256r1_mlkem768_encapsulation_key_size = secp256r1_public_key_size + mlkem.ek_size_768

// secp256r1_mlkem768_decapsulation_key_size is the hybrid decapsulation key
// length (`sk_p256 || dk_mlkem768`, 32 + 2400 = 2432 bytes).
pub const secp256r1_mlkem768_decapsulation_key_size = secp256r1_private_key_size + mlkem.dk_size_768

// secp256r1_mlkem768_ciphertext_size is the hybrid ciphertext length
// (`ct_p256 || ct_mlkem768`, 65 + 1088 = 1153 bytes).
pub const secp256r1_mlkem768_ciphertext_size = secp256r1_public_key_size + mlkem.ct_size_768

// secp256r1_mlkem768_shared_secret_size is the TLS 1.3 SecP256r1MLKEM768
// concatenated shared secret length (`ss_p256 || ss_mlkem`, 32 + 32 = 64 bytes).
pub const secp256r1_mlkem768_shared_secret_size = secp256r1_private_key_size +
	mlkem.shared_secret_size

// secp256r1_mlkem768_label is the custom domain-separation label for optional
// vpqc SecP256r1MLKEM768 HKDF-SHA256 standalone KEM derivation (26 bytes).
pub const secp256r1_mlkem768_label = 'vpqc-secp256r1-mlkem768-v1'

// SecP256r1CombinerMode selects the shared-secret output format for SecP256r1MLKEM768.
// `.tls_concat` (default) returns the 64-byte `ss_p256 || ss_mlkem` per draft-ietf-tls-ecdhe-mlkem / RFC 10024.
// `.sha3_256` and `.hkdf_sha256` are optional custom 32-byte standalone KEM combiners.
pub enum SecP256r1CombinerMode {
	tls_concat
	sha3_256
	hkdf_sha256
}

// SecP256r1CombinerOpts configures SecP256r1MLKEM768 shared-secret derivation and explicit opt-in.
// Callers MUST pass `allow_experimental_unaudited: true` explicitly.
@[params]
pub struct SecP256r1CombinerOpts {
pub:
	mode                         SecP256r1CombinerMode = .tls_concat
	salt                         []u8
	info                         string
	allow_experimental_unaudited bool
}

// SecP256r1Mlkem768EncapsulationKey holds a validated SecP256r1MLKEM768 public
// encapsulation key (`pk_p256 || ek_mlkem768`, 1249 bytes).
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub struct SecP256r1Mlkem768EncapsulationKey {
	mlkem_ek mlkem.EncapsulationKey
	p256_pk  []u8
	raw      []u8
}

// SecP256r1Mlkem768DecapsulationKey holds a SecP256r1MLKEM768 private
// decapsulation key (`sk_p256 || dk_mlkem768`, 2432 bytes).
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub struct SecP256r1Mlkem768DecapsulationKey {
mut:
	mlkem_dk mlkem.DecapsulationKey
	p256_sk  []u8
	p256_pk  []u8
	raw      []u8
	zeroized bool
}

fn p256_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != secp256r1_private_key_size {
		return error('hybrid: invalid P-256 scalar length ${scalar.len}, expected ${secp256r1_private_key_size}')
	}
	// Pure-V secp256r1 scalar multiplication (secp256r1.v); the scalar is
	// range-checked to [1, n-1] inside.
	return secp256_public_from_scalar(scalar)
}

fn p256_validate_peer(peer_pk []u8) ! {
	if peer_pk.len != secp256r1_public_key_size {
		return error('hybrid: invalid P-256 public key length ${peer_pk.len}, expected ${secp256r1_public_key_size}')
	}
	if subtle.constant_time_is_zero(peer_pk) == 1 {
		return error('hybrid: P-256 public key is all zeros')
	}
	// Validates prefix, coordinate range, and the curve equation.
	_, _ := secp256_peer_point(peer_pk)!
}

fn p256_shared(scalar []u8, peer_pk []u8) ![]u8 {
	return secp256_shared_secret(scalar, peer_pk)
}

fn secp256_combine(ss_p256 []u8, ss_mlkem []u8, opts SecP256r1CombinerOpts) ![]u8 {
	return match opts.mode {
		.tls_concat {
			mut out := []u8{cap: ss_p256.len + ss_mlkem.len}
			out << ss_p256
			out << ss_mlkem
			out
		}
		.sha3_256 {
			mut ikm := []u8{cap: ss_p256.len + ss_mlkem.len}
			ikm << ss_p256
			ikm << ss_mlkem
			defer {
				subtle.zeroize(mut ikm)
			}
			sha3.sum256(ikm)
		}
		.hkdf_sha256 {
			mut ikm := []u8{cap: ss_p256.len + ss_mlkem.len}
			ikm << ss_p256
			ikm << ss_mlkem
			defer {
				subtle.zeroize(mut ikm)
			}
			info := if opts.info.len > 0 { opts.info } else { secp256r1_mlkem768_label }
			hkdf.key(sha256.new, ikm, opts.salt, info, shared_secret_size)!
		}
	}
}

fn validate_secp256r1_ek(ek &SecP256r1Mlkem768EncapsulationKey) ! {
	if ek.raw.len != secp256r1_mlkem768_encapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 encapsulation key length ${ek.raw.len}')
	}
	p256_validate_peer(ek.p256_pk)!
}

// bytes returns a copy of the 1249-byte encoded encapsulation key (`pk_p256 || ek_mlkem768`).
pub fn (ek &SecP256r1Mlkem768EncapsulationKey) bytes() []u8 {
	return ek.raw.clone()
}

// equal compares two encapsulation keys in constant time.
pub fn (ek &SecP256r1Mlkem768EncapsulationKey) equal(other &SecP256r1Mlkem768EncapsulationKey) bool {
	return subtle.constant_time_compare(ek.raw, other.raw) == 1
}

// secp256r1_mlkem768_encapsulation_key_from_bytes validates and decodes a
// 1249-byte SecP256r1MLKEM768 encapsulation key (`pk_p256 || ek_mlkem768`),
// including P-256 point validation. Requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encapsulation_key_from_bytes(raw []u8, opts HybridOpts) !SecP256r1Mlkem768EncapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encapsulation_key_from_bytes')!
	if raw.len != secp256r1_mlkem768_encapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 encapsulation key length ${raw.len}, expected ${secp256r1_mlkem768_encapsulation_key_size}')
	}
	p256_bytes := raw[..secp256r1_public_key_size]
	p256_validate_peer(p256_bytes)!
	mlkem_ek := mlkem.encapsulation_key_from_bytes(.ml_kem_768, raw[secp256r1_public_key_size..secp256r1_mlkem768_encapsulation_key_size])!
	return SecP256r1Mlkem768EncapsulationKey{
		mlkem_ek: mlkem_ek
		p256_pk:  p256_bytes.clone()
		raw:      raw.clone()
	}
}

// bytes returns a copy of the 2432-byte encoded decapsulation key (`sk_p256 || dk_mlkem768`).
// Call `subtle.zeroize(mut b)` on the returned slice after serialization.
pub fn (dk &SecP256r1Mlkem768DecapsulationKey) bytes() []u8 {
	return dk.raw.clone()
}

// encapsulation_key derives the matching 1249-byte encapsulation key from `dk`.
pub fn (dk &SecP256r1Mlkem768DecapsulationKey) encapsulation_key() !SecP256r1Mlkem768EncapsulationKey {
	if dk.zeroized {
		return error('hybrid: SecP256r1MLKEM768 decapsulation key has been zeroized')
	}
	p256_pk := p256_public_from_scalar(dk.p256_sk)!
	mlkem_ek := dk.mlkem_dk.encapsulation_key()!
	mut raw := []u8{cap: secp256r1_mlkem768_encapsulation_key_size}
	raw << p256_pk
	raw << mlkem_ek.bytes()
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
// 2432-byte SecP256r1MLKEM768 decapsulation key (`sk_p256 || dk_mlkem768`).
// The P-256 scalar is range-checked to [1, n-1]. Requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_decapsulation_key_from_bytes(raw []u8, opts HybridOpts) !SecP256r1Mlkem768DecapsulationKey {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_decapsulation_key_from_bytes')!
	if raw.len != secp256r1_mlkem768_decapsulation_key_size {
		return error('hybrid: invalid SecP256r1MLKEM768 decapsulation key length ${raw.len}, expected ${secp256r1_mlkem768_decapsulation_key_size}')
	}
	mut p256_sk := raw[..secp256r1_private_key_size].clone()
	p256_pk := p256_public_from_scalar(p256_sk) or {
		subtle.zeroize(mut p256_sk)
		return err
	}
	mlkem_dk := mlkem.decapsulation_key_from_bytes(.ml_kem_768, raw[secp256r1_private_key_size..secp256r1_mlkem768_decapsulation_key_size]) or {
		subtle.zeroize(mut p256_sk)
		return err
	}
	return SecP256r1Mlkem768DecapsulationKey{
		mlkem_dk: mlkem_dk
		p256_sk:  p256_sk
		p256_pk:  p256_pk
		raw:      raw.clone()
	}
}

fn secp256_draw_valid_scalar(context string) ![]u8 {
	for _ in 0 .. 4 {
		mut candidate := rand.bytes(secp256r1_private_key_size)!
		if secp256_scalar_valid(candidate) {
			return candidate
		}
		subtle.zeroize(mut candidate)
	}
	return error('hybrid: failed to draw a valid P-256 scalar for ${context}')
}

// secp256r1_mlkem768_keygen generates a fresh SecP256r1MLKEM768 hybrid keypair
// using `crypto.rand.bytes`.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_keygen(opts HybridOpts) !(SecP256r1Mlkem768EncapsulationKey, SecP256r1Mlkem768DecapsulationKey) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_keygen')!
	mut d := rand.bytes(mlkem.seed_d_size)!
	mut z := rand.bytes(mlkem.seed_z_size)!
	mut p256_sk := secp256_draw_valid_scalar('SecP256r1MLKEM768 keygen')!
	defer {
		subtle.zeroize(mut d)
		subtle.zeroize(mut z)
		subtle.zeroize(mut p256_sk)
	}
	return secp256r1_mlkem768_keygen_derand(d, z, p256_sk,
		allow_experimental_unaudited: true
	)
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
	ek_raw << p256_pk
	ek_raw << mlkem_ek.bytes()

	mut dk_raw := []u8{cap: secp256r1_mlkem768_decapsulation_key_size}
	mut mlkem_dk_bytes := mlkem_dk.bytes()
	dk_raw << p256_sk
	dk_raw << mlkem_dk_bytes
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
// (`ct_p256 || ct_mlkem768`) and 64-byte hybrid shared secret (`ss_p256 || ss_mlkem`
// by default) using `crypto.rand.bytes`.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encaps(ek &SecP256r1Mlkem768EncapsulationKey, opts SecP256r1CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encaps')!
	validate_secp256r1_ek(ek)!
	mut m := rand.bytes(mlkem.encaps_random_size)!
	mut eph_sk := secp256_draw_valid_scalar('SecP256r1MLKEM768 encaps')!
	defer {
		subtle.zeroize(mut m)
		subtle.zeroize(mut eph_sk)
	}
	return secp256r1_mlkem768_encaps_derand(ek, m, eph_sk, opts)
}

// secp256r1_mlkem768_encaps_derand deterministically performs hybrid
// encapsulation from ML-KEM randomness `m` and ephemeral P-256 scalar `eph_sk`.
// WARNING: Intended ONLY for KAT verification and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_encaps_derand(ek &SecP256r1Mlkem768EncapsulationKey, m []u8, eph_sk []u8, opts SecP256r1CombinerOpts) !([]u8, []u8) {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_encaps_derand')!
	validate_secp256r1_ek(ek)!
	ct_p256 := p256_public_from_scalar(eph_sk)!
	mut ss_p256 := p256_shared(eph_sk, ek.p256_pk)!
	defer {
		subtle.zeroize(mut ss_p256)
	}
	ct_mlkem, mut ss_mlkem := mlkem.encaps_derand(&ek.mlkem_ek, m)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}

	mut ct := []u8{cap: secp256r1_mlkem768_ciphertext_size}
	ct << ct_p256
	ct << ct_mlkem

	ss := secp256_combine(ss_p256, ss_mlkem, opts)!
	return ct, ss
}

// secp256r1_mlkem768_decaps decapsulates a 1153-byte hybrid ciphertext
// (`ct_p256 || ct_mlkem768`) and derives the hybrid shared secret (64-byte
// `ss_p256 || ss_mlkem` by default). An off-curve or malformed P-256 ciphertext
// point is rejected with an error.
// EXPERIMENTAL / DRAFT: requires `allow_experimental_unaudited: true`.
pub fn secp256r1_mlkem768_decaps(dk &SecP256r1Mlkem768DecapsulationKey, ciphertext []u8, opts SecP256r1CombinerOpts) ![]u8 {
	require_experimental_kem(opts.allow_experimental_unaudited, 'secp256r1_mlkem768_decaps')!
	if dk.zeroized {
		return error('hybrid: SecP256r1MLKEM768 decapsulation key has been zeroized')
	}
	if ciphertext.len != secp256r1_mlkem768_ciphertext_size {
		return error('hybrid: invalid SecP256r1MLKEM768 ciphertext length ${ciphertext.len}, expected ${secp256r1_mlkem768_ciphertext_size}')
	}
	ct_p256 := ciphertext[..secp256r1_public_key_size]
	ct_mlkem := ciphertext[secp256r1_public_key_size..secp256r1_mlkem768_ciphertext_size]

	mut ss_p256 := p256_shared(dk.p256_sk, ct_p256)!
	defer {
		subtle.zeroize(mut ss_p256)
	}
	mut ss_mlkem := mlkem.decaps(&dk.mlkem_dk, ct_mlkem)!
	defer {
		subtle.zeroize(mut ss_mlkem)
	}

	return secp256_combine(ss_p256, ss_mlkem, opts)
}
