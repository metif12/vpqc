module hybrid

import encoding.hex
import vpqc.mlkem

fn test_wire_sizes_and_roundtrip() {
	assert encapsulation_key_size == 1216
	assert decapsulation_key_size == 2432
	assert ciphertext_size == 1120
	assert shared_secret_size == 32

	ek, mut dk := keygen() or { panic(err) }
	ek_bytes := ek.bytes()
	assert ek_bytes.len == 1216
	assert dk.bytes().len == 2432

	ek2 := encapsulation_key_from_bytes(ek_bytes) or { panic(err) }
	assert ek.equal(&ek2)
	ek_from_dk := dk.encapsulation_key() or { panic(err) }
	assert ek.equal(&ek_from_dk)

	dk2 := decapsulation_key_from_bytes(dk.bytes()) or { panic(err) }

	ct, ss := encaps(&ek2) or { panic(err) }
	assert ct.len == 1120
	assert ss.len == 32

	ss_dec := decaps(&dk2, ct) or { panic(err) }
	assert ss_dec == ss

	// Tampering ML-KEM portion of ciphertext must yield an unrelated secret via implicit rejection.
	mut bad_ct_kem := ct.clone()
	bad_ct_kem[0] ^= 0x01
	ss_bad_kem := decaps(&dk, bad_ct_kem) or { panic(err) }
	assert ss_bad_kem != ss

	// Tampering X25519 portion of ciphertext must yield an unrelated secret.
	mut bad_ct_x := ct.clone()
	bad_ct_x[mlkem.ct_size_768] ^= 0x01
	ss_bad_x := decaps(&dk, bad_ct_x) or { panic(err) }
	assert ss_bad_x != ss

	dk.zeroize()
	if _ := decaps(&dk, ct) {
		assert false, 'zeroized decapsulation key must reject decaps'
	}
}

fn test_python_cryptography_and_openssl_differential_vector() {
	// Cross-checked against OpenSSL 4.1.1 ML-KEM-768 and Python cryptography 51.0.1 X25519/SHA3-256/HKDF.
	d := hex.decode('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f') or {
		panic(err)
	}
	z := hex.decode('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f') or {
		panic(err)
	}
	m := hex.decode('c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf') or {
		panic(err)
	}
	sk_a := hex.decode('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20') or {
		panic(err)
	}
	sk_b := hex.decode('2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40') or {
		panic(err)
	}

	ek, mut dk := keygen_derand(d, z, sk_a) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ek_bytes := ek.bytes()
	assert ek_bytes[mlkem.ek_size_768..].hex() == '07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c'

	// Default SHA3-256 combiner
	ct, ss_sha3 := encaps_derand(&ek, m, sk_b) or { panic(err) }
	assert ct[mlkem.ct_size_768..].hex() == '5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b'
	assert ss_sha3.hex() == '9762c61916eebd302af298b2b517c2b7d41d108accffbdfec42217c85bd61558'
	assert decaps(&dk, ct) or { panic(err) } == ss_sha3

	// Labeled HKDF-SHA256 combiner
	salt := 'vpqc-hybrid-salt'.bytes()
	ct_h, ss_hkdf := encaps_derand(&ek, m, sk_b,
		mode: .hkdf_sha256
		salt: salt
		info: 'vpqc-x25519-mlkem768-v1'
	) or { panic(err) }
	assert ct_h == ct
	assert ss_hkdf.hex() == '0de259a43d093b96dfc8aff3be64fc4082c5b91ed4872fd6f549c7f2808ce47c'
	assert decaps(&dk, ct_h,
		mode: .hkdf_sha256
		salt: salt
		info: 'vpqc-x25519-mlkem768-v1'
	) or { panic(err) } == ss_hkdf
}

fn test_rejects_malformed_and_zero_x25519_inputs() {
	ek, mut dk := keygen() or { panic(err) }
	defer {
		dk.zeroize()
	}
	mut zero_ek := ek.bytes()
	for i in mlkem.ek_size_768 .. encapsulation_key_size {
		zero_ek[i] = 0
	}
	if _ := encapsulation_key_from_bytes(zero_ek) {
		assert false, 'all-zero X25519 ek component must be rejected'
	}

	ct, _ := encaps(&ek) or { panic(err) }
	mut zero_ct := ct.clone()
	for i in mlkem.ct_size_768 .. ciphertext_size {
		zero_ct[i] = 0
	}
	if _ := decaps(&dk, zero_ct) {
		assert false, 'all-zero X25519 ciphertext component must be rejected'
	}

	// Low-order X25519 point (u = 1) produces all-zero shared secret and must be rejected.
	mut low_order_ct := ct.clone()
	low_order_ct[mlkem.ct_size_768] = 1
	for i in mlkem.ct_size_768 + 1 .. ciphertext_size {
		low_order_ct[i] = 0
	}
	if _ := decaps(&dk, low_order_ct) {
		assert false, 'low-order X25519 point must be rejected'
	}
}
