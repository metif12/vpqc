module codec

import encoding.hex

fn test_spki_roundtrip_all_catalogued_algorithms() {
	for info in all_oids() {
		raw := []u8{len: info.public_key_size, init: u8((index * 7 + 3) % 256)}
		der := encode_spki(info.algorithm, raw) or { panic(err) }
		alg, parsed := parse_spki(der) or { panic(err) }
		assert alg == info.algorithm, 'SPKI roundtrip algorithm for ${info.name}'
		assert parsed == raw, 'SPKI roundtrip key bytes for ${info.name}'
	}
}

fn test_spki_openssl_golden_vector_slh_dsa_shake_128f() {
	// Byte-identical to `openssl pkey -pubout -outform DER` for an
	// SLH-DSA-SHAKE-128f key generated with OpenSSL 4.1.0
	// (`openssl genpkey -algorithm SLH-DSA-SHAKE-128f`).
	raw := hex.decode('7ec35326efe5228eed86b0ce75351e22ebfded5b406734591666dd3c7b3c8ae5') or {
		panic(err)
	}
	want_der := hex.decode('3030300b060960864801650304031b0321007ec35326efe5228eed86b0ce75351e22ebfded5b406734591666dd3c7b3c8ae5') or {
		panic(err)
	}
	got_der := encode_spki(.slh_dsa_shake_128f, raw) or { panic(err) }
	assert got_der == want_der, 'encode_spki must match OpenSSL DER byte-for-byte'
	alg, parsed := parse_spki(want_der) or { panic(err) }
	assert alg == .slh_dsa_shake_128f
	assert parsed == raw
}

fn test_spki_mlkem768_length_and_prefix() {
	raw := []u8{len: 1184, init: u8(index % 251)}
	der := encode_spki(.ml_kem_768, raw) or { panic(err) }
	// SEQUENCE(1186) { SEQUENCE(11){OID 2.16.840.1.101.3.4.4.2}, BITSTRING... }
	assert der.len == 1206
	assert der[..21].hex() == '308204b2300b0609608648016503040402038204a1'
	_, parsed := parse_spki(der) or { panic(err) }
	assert parsed == raw
}

fn test_spki_rejects_malformed_input() {
	raw := []u8{len: 32, init: u8(index + 1)}
	good := encode_spki(.slh_dsa_shake_128f, raw) or { panic(err) }

	// Wrong raw size on encode.
	if _ := encode_spki(.slh_dsa_shake_128f, raw[..31]) {
		assert false, 'encode_spki must reject wrong public key size'
	}

	// Trailing byte after the outer SEQUENCE.
	mut trailing := good.clone()
	trailing << u8(0x00)
	if _, _ := parse_spki(trailing) {
		assert false, 'parse_spki must reject trailing data'
	}

	// Truncated input.
	if _, _ := parse_spki(good[..good.len - 1]) {
		assert false, 'parse_spki must reject truncated DER'
	}

	// Non-zero BIT STRING unused-bits byte (offset: SEQ hdr 2 + alg SEQ 13 + tag/len 2 = 17).
	mut bad_bits := good.clone()
	bad_bits[17] = 0x03
	if _, _ := parse_spki(bad_bits) {
		assert false, 'parse_spki must reject non-zero unused-bits byte'
	}

	// Parameters present (NULL) inside AlgorithmIdentifier must be rejected:
	// rebuild with a NULL parameters element appended to the OID.
	mut with_params := good.clone()
	// Insert NULL TLV (05 00) before the BIT STRING tag at offset 15 and
	// bump the two enclosing lengths (all lengths here are short-form).
	with_params.insert(15, u8(0x00))
	with_params.insert(15, u8(0x05))
	with_params[1] += 2
	with_params[3] += 2
	if _, _ := parse_spki(with_params) {
		assert false, 'parse_spki must reject present algorithm parameters'
	}

	// Unknown OID (last OID arc changed 0x1b -> 0x32, not in catalog).
	mut bad_oid := good.clone()
	bad_oid[14] = 0x32
	if _, _ := parse_spki(bad_oid) {
		assert false, 'parse_spki must reject uncatalogued OID'
	}

	// Empty and oversized inputs.
	if _, _ := parse_spki([]u8{}) {
		assert false, 'parse_spki must reject empty input'
	}
	if _, _ := parse_spki([]u8{len: max_spki_der_bytes + 1}) {
		assert false, 'parse_spki must reject oversized input'
	}
}

fn test_spki_rejects_non_canonical_der_lengths() {
	// Short length encoded in long form: 0x81 0x20 (32 < 128).
	mut short_long := [u8(0x30), 0x81, 0x20]
	short_long << []u8{len: 32}
	if _, _ := parse_spki(short_long) {
		assert false, 'parse_spki must reject non-canonical 0x81 0x20 length'
	}
	if _, _ := der_length([u8(0x81), 0x20], 0) {
		assert false, 'der_length must reject non-canonical 0x81 0x20 length'
	}

	// Leading zero byte in long form: 0x82 0x00 0x20.
	mut leading_zero := [u8(0x30), 0x82, 0x00, 0x20]
	leading_zero << []u8{len: 32}
	if _, _ := parse_spki(leading_zero) {
		assert false, 'parse_spki must reject non-canonical 0x82 0x00 0x20 length'
	}
	if _, _ := der_length([u8(0x82), 0x00, 0x20], 0) {
		assert false, 'der_length must reject non-canonical 0x82 0x00 0x20 length'
	}

	// Indefinite length: 0x80.
	if _, _ := parse_spki([u8(0x30), 0x80, 0x05, 0x00, 0x00, 0x00]) {
		assert false, 'parse_spki must reject indefinite 0x80 length'
	}
	if _, _ := der_length([u8(0x80)], 0) {
		assert false, 'der_length must reject indefinite 0x80 length'
	}
}

fn test_spki_rejects_oversized_oid_subidentifier() {
	// 0x81 0x80 0x80 0x80 0x80 0x00 = 2^35 (overflows 31-bit signed int on final byte).
	if _ := decode_oid_content([u8(0x60), 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]) {
		assert false, 'decode_oid_content must reject 0x81 0x80 0x80 0x80 0x80 0x00 without overflow'
	}
	// 0x88 0x80 0x80 0x80 0x00 = 2^31 (just past i32 max).
	if _ := decode_oid_content([u8(0x60), 0x88, 0x80, 0x80, 0x80, 0x00]) {
		assert false, 'decode_oid_content must reject 0x88 0x80 0x80 0x80 0x00 without overflow'
	}
	// Continuation loop overflow: 7-byte subidentifier.
	if _ := decode_oid_content([u8(0x60), 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]) {
		assert false, 'decode_oid_content must reject 7-byte OID subidentifier'
	}
	// End-to-end parse_spki with crafted oversized OID subidentifier.
	oid_tlv := [u8(0x06), 0x07, 0x60, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]
	alg_seq := der_seq(oid_tlv)
	mut spki_body := alg_seq.clone()
	spki_body << der_bitstr([]u8{len: 32})
	spki := der_seq(spki_body)
	if _, _ := parse_spki(spki) {
		assert false, 'parse_spki must reject crafted oversized OID subidentifier'
	}
	// Boundary: 0x87 0xff 0xff 0xff 0x7f = 0x7fffffff must decode cleanly without overflow.
	max_valid := decode_oid_content([u8(0x60), 0x87, 0xff, 0xff, 0xff, 0x7f]) or { panic(err) }
	assert max_valid == '2.16.2147483647'
}
