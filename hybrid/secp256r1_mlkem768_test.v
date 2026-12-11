module hybrid

import encoding.hex
import vpqc.mlkem

fn test_secp256r1_requires_explicit_experimental_opt_in() {
	ek, mut dk := secp256r1_mlkem768_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	if _ := secp256r1_mlkem768_encapsulation_key_from_bytes(ek.bytes()) {
		assert false, 'secp256r1 encapsulation_key_from_bytes must reject without opt-in'
	}
	if _ := secp256r1_mlkem768_decapsulation_key_from_bytes(dk.bytes()) {
		assert false, 'secp256r1 decapsulation_key_from_bytes must reject without opt-in'
	}
	if _, _ := secp256r1_mlkem768_encaps(&ek) {
		assert false, 'secp256r1 encaps must reject without opt-in'
	}
	ct, _ := secp256r1_mlkem768_encaps(&ek, allow_experimental_unaudited: true) or { panic(err) }
	if _ := secp256r1_mlkem768_decaps(&dk, ct) {
		assert false, 'secp256r1 decaps must reject without opt-in'
	}
}

fn test_secp256r1_wire_sizes_and_roundtrip() {
	assert secp256r1_mlkem768_tls_named_group == u16(0x11eb)
	assert secp256r1_mlkem768_encapsulation_key_size == 1249
	assert secp256r1_mlkem768_decapsulation_key_size == 2432
	assert secp256r1_mlkem768_ciphertext_size == 1153
	assert secp256r1_mlkem768_shared_secret_size == 64

	ek, mut dk := secp256r1_mlkem768_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	assert ek.bytes().len == 1249
	assert dk.bytes().len == 2432
	// TLS 0x11eb puts P-256 first (`pk_p256 || ek_mlkem768`).
	assert ek.bytes()[0] == 0x04

	ek2 := secp256r1_mlkem768_encapsulation_key_from_bytes(ek.bytes(),
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ek.equal(&ek2)
	ek_from_dk := dk.encapsulation_key() or { panic(err) }
	assert ek.equal(&ek_from_dk)

	mut dk2 := secp256r1_mlkem768_decapsulation_key_from_bytes(dk.bytes(),
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		dk2.zeroize()
	}

	// Default TLS group 0x11eb mode returns 64-byte `ss_p256 || ss_mlkem`.
	ct_tls, ss_tls := secp256r1_mlkem768_encaps(&ek2,
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ct_tls.len == 1153
	assert ct_tls[0] == 0x04, 'P-256 ciphertext component must come first and be uncompressed'
	assert ss_tls.len == 64
	ss_tls_dec := secp256r1_mlkem768_decaps(&dk2, ct_tls,
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ss_tls_dec == ss_tls

	for mode in [SecP256r1CombinerMode.sha3_256, .hkdf_sha256] {
		ct, ss := secp256r1_mlkem768_encaps(&ek2,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { panic(err) }
		assert ct.len == 1153
		assert ss.len == 32
		assert ct[0] == 0x04, 'P-256 ciphertext component must be uncompressed'
		ss_dec := secp256r1_mlkem768_decaps(&dk2, ct,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { panic(err) }
		assert ss_dec == ss, 'secp256r1 hybrid roundtrip for mode ${mode}'
	}

	// Tampering the ML-KEM portion (bytes 65..1153) yields the same P-256 half
	// and an unrelated ML-KEM half (implicit rejection).
	mut bad_ct_kem := ct_tls.clone()
	bad_ct_kem[secp256r1_public_key_size] ^= 0x01
	ss_bad := secp256r1_mlkem768_decaps(&dk, bad_ct_kem, allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert ss_bad[..32] == ss_tls[..32]
	assert ss_bad[32..64] != ss_tls[32..64]
	assert ss_bad != ss_tls

	// Invalid encapsulation key passed directly to encaps must fail immediately.
	bad_struct_ek := SecP256r1Mlkem768EncapsulationKey{}
	if _, _ := secp256r1_mlkem768_encaps(&bad_struct_ek, allow_experimental_unaudited: true) {
		assert false, 'invalid encapsulation key must be rejected immediately by encaps'
	}

	dk.zeroize()
	if _ := secp256r1_mlkem768_decaps(&dk, ct_tls, allow_experimental_unaudited: true) {
		assert false, 'zeroized secp256r1 decapsulation key must reject decaps'
	}
}

fn test_secp256r1_derand_deterministic_and_component_matches_python() {
	// P-256 scalars 2 (static) and 3 (ephemeral): public points and the
	// ECDH X-coordinate below were cross-checked against Python
	// `cryptography` (ECDH SECP256R1), independent of the V stdlib path.
	d := []u8{len: 32, init: u8(index + 1)}
	z := []u8{len: 32, init: u8(index + 33)}
	mut sk_a := []u8{len: 32}
	sk_a[31] = 2
	mut sk_b := []u8{len: 32}
	sk_b[31] = 3

	ek, mut dk := secp256r1_mlkem768_keygen_derand(d, z, sk_a,
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ek_bytes := ek.bytes()
	assert ek_bytes[0] == 0x04
	assert ek_bytes[..secp256r1_public_key_size].hex() == '047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1'
	mlkem_ek_expected, mut mlkem_dk_expected := mlkem.keygen_derand(.ml_kem_768, d, z) or {
		panic(err)
	}
	defer {
		mlkem_dk_expected.zeroize()
	}
	assert ek_bytes[secp256r1_public_key_size..] == mlkem_ek_expected.bytes()

	m := []u8{len: 32, init: u8(index + 65)}
	ct, ss := secp256r1_mlkem768_encaps_derand(&ek, m, sk_b,
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert ct[0] == 0x04
	assert ct[..secp256r1_public_key_size].hex() == '045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032'
	mlkem_ct_expected, mlkem_ss_expected := mlkem.encaps_derand(&mlkem_ek_expected, m) or {
		panic(err)
	}
	assert ct[secp256r1_public_key_size..] == mlkem_ct_expected
	assert ss.len == 64
	ecdh_ss := secp256_shared_secret(sk_b, ek_bytes[..secp256r1_public_key_size]) or {
		panic(err)
	}
	assert ss[0..32].hex() == 'b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9'
	assert ss[0..32] == ecdh_ss
	assert ss[32..64] == mlkem_ss_expected
	ss_dec := secp256r1_mlkem768_decaps(&dk, ct, allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert ss_dec == ss

	// P-256 scalar 0 and scalar >= curve order must be rejected at decode.
	mut zero_dk := dk.bytes()
	for i in 0 .. secp256r1_private_key_size {
		zero_dk[i] = 0
	}
	if _ := secp256r1_mlkem768_decapsulation_key_from_bytes(zero_dk,
		allow_experimental_unaudited: true
	) {
		assert false, 'all-zero P-256 scalar must be rejected'
	}
	mut big_dk := dk.bytes()
	for i in 0 .. secp256r1_private_key_size {
		big_dk[i] = 0xff
	}
	if _ := secp256r1_mlkem768_decapsulation_key_from_bytes(big_dk,
		allow_experimental_unaudited: true
	) {
		assert false, 'P-256 scalar >= curve order must be rejected'
	}
}

fn test_secp256r1_pure_v_scalar_edge_vectors() {
	// Pure-V secp256r1 edge scalars: 1*G == G and (n-1)*G == -G, with
	// expected points from the secp256r1 domain parameters (FIPS 186-5).
	d := []u8{len: 32, init: u8(index + 1)}
	z := []u8{len: 32, init: u8(index + 33)}
	mut one := []u8{len: 32}
	one[31] = 1
	ek1, mut dk1 := secp256r1_mlkem768_keygen_derand(d, z, one,
		allow_experimental_unaudited: true
	) or { panic(err) }
	dk1.zeroize()
	assert ek1.bytes()[..secp256r1_public_key_size].hex() == '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'

	n_minus_1 := hex.decode('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550') or {
		panic(err)
	}
	ek2, mut dk2 := secp256r1_mlkem768_keygen_derand(d, z, n_minus_1,
		allow_experimental_unaudited: true
	) or { panic(err) }
	dk2.zeroize()
	assert ek2.bytes()[..secp256r1_public_key_size].hex() == '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a'
}

fn test_secp256r1_rejects_malformed_points() {
	ek, mut dk := secp256r1_mlkem768_keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ct, _ := secp256r1_mlkem768_encaps(&ek, allow_experimental_unaudited: true) or { panic(err) }

	// All-zero P-256 ciphertext point component.
	mut zero_ct := ct.clone()
	for i in 0 .. secp256r1_public_key_size {
		zero_ct[i] = 0
	}
	if _ := secp256r1_mlkem768_decaps(&dk, zero_ct, allow_experimental_unaudited: true) {
		assert false, 'all-zero P-256 ciphertext point must be rejected'
	}

	// Off-curve point: 0x04 || x=1 || y=1 is not on P-256.
	mut off_curve := ct.clone()
	off_curve[0] = 0x04
	for i in 1 .. secp256r1_public_key_size {
		off_curve[i] = 0
	}
	off_curve[32] = 1
	off_curve[secp256r1_public_key_size - 1] = 1
	if _ := secp256r1_mlkem768_decaps(&dk, off_curve, allow_experimental_unaudited: true) {
		assert false, 'off-curve P-256 ciphertext point must be rejected'
	}

	// Off-curve encapsulation key component must be rejected at decode.
	mut bad_ek := ek.bytes()
	bad_ek[0] = 0x04
	for i in 1 .. secp256r1_public_key_size {
		bad_ek[i] = 0
	}
	bad_ek[32] = 1
	bad_ek[secp256r1_public_key_size - 1] = 1
	if _ := secp256r1_mlkem768_encapsulation_key_from_bytes(bad_ek,
		allow_experimental_unaudited: true
	) {
		assert false, 'off-curve P-256 encapsulation key must be rejected'
	}

	// Corrupted ML-KEM decapsulation key portion (H(ek) hash) must be rejected at decode.
	mut bad_mlkem_dk := dk.bytes()
	bad_mlkem_dk[secp256r1_mlkem768_decapsulation_key_size - 33] ^= 0x01
	if _ := secp256r1_mlkem768_decapsulation_key_from_bytes(bad_mlkem_dk,
		allow_experimental_unaudited: true
	) {
		assert false, 'corrupted ML-KEM decapsulation key portion must be rejected'
	}
}
