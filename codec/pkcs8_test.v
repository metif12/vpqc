module codec

import encoding.hex

fn patterned_pkcs8_key(alg AlgorithmId) Pkcs8Key {
	info := oid_info(alg)
	mut seed := []u8{}
	if is_ml_kem(alg) {
		seed = []u8{len: 64, init: u8(0xa5)}
	} else if is_ml_dsa(alg) {
		seed = []u8{len: 32, init: u8((index * 3 + 1) % 256)}
	}
	return Pkcs8Key{
		algorithm:   alg
		seed:        seed
		private_key: []u8{len: info.private_key_size, init: u8(index % 251)}
	}
}

fn test_pkcs8_roundtrip_all_catalogued_algorithms() {
	for info in all_oids() {
		key := patterned_pkcs8_key(info.algorithm)
		der := encode_pkcs8(key) or { panic(err) }
		parsed := parse_pkcs8(der) or { panic(err) }
		assert parsed.algorithm == info.algorithm, 'PKCS#8 roundtrip algorithm for ${info.name}'
		assert parsed.seed == key.seed, 'PKCS#8 roundtrip seed for ${info.name}'
		assert parsed.private_key == key.private_key, 'PKCS#8 roundtrip key for ${info.name}'
	}
}

fn test_pkcs8_openssl_golden_vector_slh_dsa_shake_128f() {
	// Byte-identical to `openssl pkcs8 -topk8 -nocrypt` output for an
	// SLH-DSA-SHAKE-128f key generated with OpenSSL 4.1.0
	// (`openssl genpkey -algorithm SLH-DSA-SHAKE-128f`).
	sk := hex.decode('5b499c74f3e38c560dfa9575deccec29510d09080ab234002127835e63e5f1287ec35326efe5228eed86b0ce75351e22ebfded5b406734591666dd3c7b3c8ae5') or {
		panic(err)
	}
	want_der := hex.decode('3052020100300b060960864801650304031b04405b499c74f3e38c560dfa9575deccec29510d09080ab234002127835e63e5f1287ec35326efe5228eed86b0ce75351e22ebfded5b406734591666dd3c7b3c8ae5') or {
		panic(err)
	}
	got_der := encode_pkcs8(Pkcs8Key{
		algorithm:   .slh_dsa_shake_128f
		private_key: sk
	}) or { panic(err) }
	assert got_der == want_der, 'encode_pkcs8 must match OpenSSL DER byte-for-byte'
	parsed := parse_pkcs8(want_der) or { panic(err) }
	assert parsed.algorithm == .slh_dsa_shake_128f
	assert parsed.seed.len == 0
	assert parsed.private_key == sk
}

fn test_pkcs8_mlkem512_length_and_prefix() {
	key := patterned_pkcs8_key(.ml_kem_512)
	der := encode_pkcs8(key) or { panic(err) }
	assert der.len == 1730
	assert der[..24].hex() == '308206be020100300b0609608648016503040401048206aa'
	parsed := parse_pkcs8(der) or { panic(err) }
	assert parsed.seed == key.seed
	assert parsed.private_key == key.private_key
}

fn test_pkcs8_rejects_malformed_input() {
	slh_key := patterned_pkcs8_key(.slh_dsa_shake_128f)
	good := encode_pkcs8(slh_key) or { panic(err) }

	// SLH-DSA must not carry a separate seed component.
	if _ := encode_pkcs8(Pkcs8Key{
		algorithm:   .slh_dsa_shake_128f
		seed:        [u8(1)]
		private_key: slh_key.private_key
	}) {
		assert false, 'SLH-DSA PKCS#8 with seed component must be rejected'
	}

	// ML-KEM seed must be exactly 64 bytes (d||z).
	kek_key := patterned_pkcs8_key(.ml_kem_768)
	if _ := encode_pkcs8(Pkcs8Key{
		algorithm:   .ml_kem_768
		seed:        kek_key.seed[..63]
		private_key: kek_key.private_key
	}) {
		assert false, 'ML-KEM PKCS#8 with short seed must be rejected'
	}

	// Wrong-version INTEGER (0x01 instead of 0x00) at offset 4.
	mut bad_version := good.clone()
	bad_version[4] = 0x01
	if _ := parse_pkcs8(bad_version) {
		assert false, 'parse_pkcs8 must reject version != 0'
	}

	// Trailing byte and truncation.
	mut trailing := good.clone()
	trailing << u8(0x00)
	if _ := parse_pkcs8(trailing) {
		assert false, 'parse_pkcs8 must reject trailing data'
	}
	if _ := parse_pkcs8(good[..good.len - 1]) {
		assert false, 'parse_pkcs8 must reject truncated DER'
	}

	// Empty and oversized inputs.
	if _ := parse_pkcs8([]u8{}) {
		assert false, 'parse_pkcs8 must reject empty input'
	}
	if _ := parse_pkcs8([]u8{len: max_pkcs8_der_bytes + 1}) {
		assert false, 'parse_pkcs8 must reject oversized input'
	}
}
