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

fn wrap_pkcs8_raw_inner(alg AlgorithmId, inner []u8) []u8 {
	info := oid_info(alg)
	mut body := der_tlv(0x02, [u8(0x00)])
	body << der_seq(encode_oid_tlv(info.oid))
	body << der_tlv(0x04, inner)
	return der_seq(body)
}

fn extract_pkcs8_inner(der []u8) []u8 {
	body := tlv_content(der, 0, 0x30, 'SEQUENCE') or { panic(err) }
	mut pos := tlv_total_len(body, 0) or { panic(err) }
	pos += tlv_total_len(body, pos) or { panic(err) }
	return tlv_content(body, pos, 0x04, 'OCTET STRING') or { panic(err) }
}

fn test_pkcs8_choice_arms_seed_expanded_and_both() {
	for alg in [AlgorithmId.ml_kem_512, .ml_kem_768, .ml_kem_1024, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87] {
		full := patterned_pkcs8_key(alg)

		// 1. seed [0] IMPLICIT OCTET STRING (tag 0x80)
		seed_only := Pkcs8Key{
			algorithm:   alg
			seed:        full.seed
			private_key: []u8{}
		}
		der_seed := encode_pkcs8(seed_only) or { panic(err) }
		inner_seed := extract_pkcs8_inner(der_seed)
		assert inner_seed.len > 0 && inner_seed[0] == 0x80, 'seed-only must encode tag 0x80'
		parsed_seed := parse_pkcs8(der_seed) or { panic(err) }
		assert parsed_seed.algorithm == alg
		assert parsed_seed.seed == full.seed
		assert parsed_seed.private_key.len == 0

		// 2. expandedKey OCTET STRING (tag 0x04)
		expanded_only := Pkcs8Key{
			algorithm:   alg
			seed:        []u8{}
			private_key: full.private_key
		}
		der_exp := encode_pkcs8(expanded_only) or { panic(err) }
		inner_exp := extract_pkcs8_inner(der_exp)
		assert inner_exp.len > 0 && inner_exp[0] == 0x04, 'expandedKey-only must encode tag 0x04'
		parsed_exp := parse_pkcs8(der_exp) or { panic(err) }
		assert parsed_exp.algorithm == alg
		assert parsed_exp.seed.len == 0
		assert parsed_exp.private_key == full.private_key

		// 3. both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING } (tag 0x30)
		der_both := encode_pkcs8(full) or { panic(err) }
		inner_both := extract_pkcs8_inner(der_both)
		assert inner_both.len > 0 && inner_both[0] == 0x30, 'both must encode tag 0x30'
		parsed_both := parse_pkcs8(der_both) or { panic(err) }
		assert parsed_both.algorithm == alg
		assert parsed_both.seed == full.seed
		assert parsed_both.private_key == full.private_key
	}
}

fn test_pkcs8_choice_rejects_malformed_and_wrong_lengths() {
	for alg in [AlgorithmId.ml_kem_768, .ml_dsa_65] {
		full := patterned_pkcs8_key(alg)

		// Empty seed and empty private_key on encode.
		if _ := encode_pkcs8(Pkcs8Key{
			algorithm: alg
		}) {
			assert false, 'encode_pkcs8 must reject empty seed and empty private_key'
		}

		// seed [0] wrong lengths on encode and parse.
		if _ := encode_pkcs8(Pkcs8Key{
			algorithm: alg
			seed:      full.seed[..full.seed.len - 1]
		}) {
			assert false, 'encode_pkcs8 must reject short seed-only'
		}
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x80, []u8{}))) {
			assert false, 'parse_pkcs8 must reject empty seed [0]'
		}
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x80, full.seed[..full.seed.len - 1]))) {
			assert false, 'parse_pkcs8 must reject short seed [0]'
		}
		mut oversized_seed := full.seed.clone()
		oversized_seed << u8(0x00)
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x80, oversized_seed))) {
			assert false, 'parse_pkcs8 must reject oversized seed [0]'
		}
		mut trailing_seed := der_tlv(0x80, full.seed)
		trailing_seed << u8(0x00)
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, trailing_seed)) {
			assert false, 'parse_pkcs8 must reject trailing bytes after seed [0]'
		}

		// expandedKey wrong lengths on encode and parse.
		if _ := encode_pkcs8(Pkcs8Key{
			algorithm:   alg
			private_key: full.private_key[..full.private_key.len - 1]
		}) {
			assert false, 'encode_pkcs8 must reject short expandedKey-only'
		}
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x04, []u8{}))) {
			assert false, 'parse_pkcs8 must reject empty expandedKey'
		}
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x04, full.private_key[..full.private_key.len - 1]))) {
			assert false, 'parse_pkcs8 must reject short expandedKey'
		}
		mut trailing_exp := der_tlv(0x04, full.private_key)
		trailing_exp << u8(0x00)
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, trailing_exp)) {
			assert false, 'parse_pkcs8 must reject trailing bytes after expandedKey'
		}

		// both CHOICE wrong lengths / empty element / trailing element on parse.
		mut empty_seed_both := der_tlv(0x04, []u8{})
		empty_seed_both << der_tlv(0x04, full.private_key)
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_seq(empty_seed_both))) {
			assert false, 'parse_pkcs8 must reject both with empty seed'
		}
		mut empty_priv_both := der_tlv(0x04, full.seed)
		empty_priv_both << der_tlv(0x04, []u8{})
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_seq(empty_priv_both))) {
			assert false, 'parse_pkcs8 must reject both with empty expandedKey'
		}
		mut short_priv_both := der_tlv(0x04, full.seed)
		short_priv_both << der_tlv(0x04, full.private_key[..full.private_key.len - 1])
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_seq(short_priv_both))) {
			assert false, 'parse_pkcs8 must reject both with short expandedKey'
		}
		mut extra_elem_both := der_tlv(0x04, full.seed)
		extra_elem_both << der_tlv(0x04, full.private_key)
		extra_elem_both << der_tlv(0x04, [u8(0x01)])
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_seq(extra_elem_both))) {
			assert false, 'parse_pkcs8 must reject both with trailing SEQUENCE element'
		}

		// Empty inner privateKey and unsupported CHOICE tag.
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, []u8{})) {
			assert false, 'parse_pkcs8 must reject empty privateKey OCTET STRING'
		}
		if _ := parse_pkcs8(wrap_pkcs8_raw_inner(alg, der_tlv(0x81, full.seed))) {
			assert false, 'parse_pkcs8 must reject unsupported CHOICE tag 0x81'
		}
	}
}
