module hybrid

import encoding.hex
import vpqc.mlkem

fn test_x448_mlkem1024_requires_explicit_experimental_opt_in() {
	ek, mut dk := x448_mlkem1024_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	if _, _ := x448_mlkem1024_keygen() {
		assert false, 'x448_mlkem1024_keygen must reject without opt-in'
	}
	if _ := x448_mlkem1024_encapsulation_key_from_bytes(ek.bytes()) {
		assert false, 'x448_mlkem1024 encapsulation_key_from_bytes must reject without opt-in'
	}
	if _ := x448_mlkem1024_decapsulation_key_from_bytes(dk.bytes()) {
		assert false, 'x448_mlkem1024 decapsulation_key_from_bytes must reject without opt-in'
	}
	if _, _ := x448_mlkem1024_encaps(&ek) {
		assert false, 'x448_mlkem1024_encaps must reject without opt-in'
	}
	ct, _ := x448_mlkem1024_encaps(&ek, allow_experimental_unaudited: true) or { panic(err) }
	if _ := x448_mlkem1024_decaps(&dk, ct) {
		assert false, 'x448_mlkem1024_decaps must reject without opt-in'
	}
}

fn test_x448_mlkem1024_wire_sizes_and_roundtrip() {
	assert x448_mlkem1024_encapsulation_key_size == 1624
	assert x448_mlkem1024_decapsulation_key_size == 3224
	assert x448_mlkem1024_ciphertext_size == 1624

	ek, mut dk := x448_mlkem1024_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	assert ek.bytes().len == 1624
	assert dk.bytes().len == 3224

	ek2 := x448_mlkem1024_encapsulation_key_from_bytes(ek.bytes(),
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ek.equal(&ek2)
	ek_from_dk := dk.encapsulation_key() or { panic(err) }
	assert ek.equal(&ek_from_dk)

	mut dk2 := x448_mlkem1024_decapsulation_key_from_bytes(dk.bytes(),
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		dk2.zeroize()
	}

	for mode in [CombinerMode.xwing_sha3_256, .sha3_256, .hkdf_sha256] {
		ct, ss := x448_mlkem1024_encaps(&ek2,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { panic(err) }
		assert ct.len == 1624
		assert ss.len == 32
		ss_dec := x448_mlkem1024_decaps(&dk2, ct,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { panic(err) }
		assert ss_dec == ss, 'x448 hybrid roundtrip for mode ${mode}'
	}

	// Tampering the ML-KEM portion yields an unrelated secret (implicit rejection).
	ct, ss := x448_mlkem1024_encaps(&ek, allow_experimental_unaudited: true) or { panic(err) }
	mut bad_ct_kem := ct.clone()
	bad_ct_kem[0] ^= 0x01
	ss_bad := x448_mlkem1024_decaps(&dk, bad_ct_kem, allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert ss_bad != ss

	dk.zeroize()
	if _ := x448_mlkem1024_decaps(&dk, ct, allow_experimental_unaudited: true) {
		assert false, 'zeroized x448 decapsulation key must reject decaps'
	}
}

fn test_x448_mlkem1024_rfc7748_component_vector() {
	// Static/ephemeral X448 scalars are the RFC 7748 §6.2 Diffie-Hellman
	// keys; the X448 public components must match the RFC public keys.
	d := []u8{len: 32, init: u8(index + 1)}
	z := []u8{len: 32, init: u8(index + 33)}
	alice_sk := hex.decode('9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b') or {
		panic(err)
	}
	bob_sk := hex.decode('1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d') or {
		panic(err)
	}
	ek, mut dk := x448_mlkem1024_keygen_derand(d, z, alice_sk,
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		dk.zeroize()
	}
	assert ek.bytes()[mlkem.ek_size_1024..].hex() == '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0'

	m := []u8{len: 32, init: u8(index + 65)}
	ct, ss := x448_mlkem1024_encaps_derand(&ek, m, bob_sk,
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ct[mlkem.ct_size_1024..].hex() == '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609'
	ss_dec := x448_mlkem1024_decaps(&dk, ct, allow_experimental_unaudited: true) or { panic(err) }
	assert ss_dec == ss
}

fn test_x448_mlkem1024_rejects_malformed_inputs() {
	ek, mut dk := x448_mlkem1024_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ct, _ := x448_mlkem1024_encaps(&ek, allow_experimental_unaudited: true) or { panic(err) }

	// All-zero X448 ciphertext component (small-order) must be rejected.
	mut zero_ct := ct.clone()
	for i in mlkem.ct_size_1024 .. x448_mlkem1024_ciphertext_size {
		zero_ct[i] = 0
	}
	if _ := x448_mlkem1024_decaps(&dk, zero_ct, allow_experimental_unaudited: true) {
		assert false, 'all-zero X448 ciphertext component must be rejected'
	}

	// All-zero X448 scalar must be rejected at decapsulation-key decode.
	mut zero_dk := dk.bytes()
	for i in mlkem.dk_size_1024 .. x448_mlkem1024_decapsulation_key_size {
		zero_dk[i] = 0
	}
	if _ := x448_mlkem1024_decapsulation_key_from_bytes(zero_dk,
		allow_experimental_unaudited: true
	) {
		assert false, 'all-zero X448 scalar must be rejected'
	}

	// All-zero X448 encapsulation component must be rejected at decode.
	mut zero_ek := ek.bytes()
	for i in mlkem.ek_size_1024 .. x448_mlkem1024_encapsulation_key_size {
		zero_ek[i] = 0
	}
	if _ := x448_mlkem1024_encapsulation_key_from_bytes(zero_ek,
		allow_experimental_unaudited: true
	) {
		assert false, 'all-zero X448 encapsulation component must be rejected'
	}

	// Corrupted ML-KEM decapsulation key portion (H(ek) hash) must be rejected at decode.
	mut bad_mlkem_dk := dk.bytes()
	bad_mlkem_dk[mlkem.dk_size_1024 - 33] ^= 0x01
	if _ := x448_mlkem1024_decapsulation_key_from_bytes(bad_mlkem_dk,
		allow_experimental_unaudited: true
	) {
		assert false, 'corrupted ML-KEM decapsulation key portion must be rejected'
	}
}
