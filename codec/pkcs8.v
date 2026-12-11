module codec

// max_pkcs8_der_bytes caps total PKCS#8 PrivateKeyInfo DER input size (128 KiB),
// matching the existing PEM payload cap in this package.
pub const max_pkcs8_der_bytes = 128 * 1024

// Pkcs8Key holds the decoded components of a PKCS#8 PrivateKeyInfo for a
// catalogued PQC algorithm. `seed` carries the inner seed component for
// ML-KEM (64-byte d||z) and ML-DSA (32-byte seed); it is empty for SLH-DSA.
// `private_key` carries the decapsulation key (ML-KEM), the semi-expanded
// private key (ML-DSA), or the seed||prf secret key (SLH-DSA).
// Callers MUST zeroize `seed` and `private_key` copies after use.
pub struct Pkcs8Key {
pub:
	algorithm   AlgorithmId
	seed        []u8
	private_key []u8
}

fn is_ml_kem(alg AlgorithmId) bool {
	return alg in [.ml_kem_512, .ml_kem_768, .ml_kem_1024]
}

fn is_ml_dsa(alg AlgorithmId) bool {
	return alg in [.ml_dsa_44, .ml_dsa_65, .ml_dsa_87]
}

fn validate_pkcs8_key(key Pkcs8Key) !Pkcs8Key {
	info := oid_info(key.algorithm)
	if key.private_key.len != info.private_key_size {
		return error('codec: invalid ${info.name} private key size ${key.private_key.len}, expected ${info.private_key_size}')
	}
	if is_ml_kem(key.algorithm) {
		if key.seed.len != 64 {
			return error('codec: ML-KEM PKCS#8 seed (d||z) must be 64 bytes, got ${key.seed.len}')
		}
	} else if is_ml_dsa(key.algorithm) {
		if key.seed.len != 32 {
			return error('codec: ML-DSA PKCS#8 seed must be 32 bytes, got ${key.seed.len}')
		}
	} else if key.seed.len != 0 {
		return error('codec: SLH-DSA PKCS#8 private key carries no separate seed component')
	}
	return key
}

// encode_pkcs8 encodes a PQC private key as PKCS#8 PrivateKeyInfo DER
// (`SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }`, absent
// parameters), matching the OpenSSL 4.1.x encodings: ML-KEM and ML-DSA
// wrap an inner `SEQUENCE { OCTET STRING seed, OCTET STRING key }`, while
// SLH-DSA carries the raw seed||prf bytes directly.
pub fn encode_pkcs8(key Pkcs8Key) ![]u8 {
	checked := validate_pkcs8_key(key)!
	info := oid_info(checked.algorithm)
	mut inner := checked.private_key.clone()
	if is_ml_kem(checked.algorithm) || is_ml_dsa(checked.algorithm) {
		mut inner_content := der_tlv(0x04, checked.seed)
		inner_content << der_tlv(0x04, checked.private_key)
		inner = der_seq(inner_content)
	}
	mut body := der_tlv(0x02, [u8(0x00)])
	body << der_seq(encode_oid_tlv(info.oid))
	body << der_tlv(0x04, inner)
	return der_seq(body)
}

// parse_pkcs8 parses PKCS#8 PrivateKeyInfo DER for a catalogued PQC
// algorithm into its seed/key components. The version MUST be 0,
// parameters MUST be absent, component sizes MUST match the catalog
// exactly, and the input MUST be consumed exactly.
pub fn parse_pkcs8(der []u8) !Pkcs8Key {
	if der.len == 0 || der.len > max_pkcs8_der_bytes {
		return error('codec: PKCS#8 DER size ${der.len} out of bounds [1, ${max_pkcs8_der_bytes}]')
	}
	body := tlv_content(der, 0, 0x30, 'SEQUENCE (PrivateKeyInfo)')!
	if tlv_total_len(der, 0)! != der.len {
		return error('codec: trailing data after PrivateKeyInfo SEQUENCE')
	}
	version := tlv_content(body, 0, 0x02, 'INTEGER (version)')!
	if version.len != 1 || version[0] != 0x00 {
		return error('codec: PKCS#8 version must be INTEGER 0')
	}
	mut pos := tlv_total_len(body, 0)!
	alg_id := tlv_content(body, pos, 0x30, 'SEQUENCE (AlgorithmIdentifier)')!
	oid_bytes := tlv_content(alg_id, 0, 0x06, 'OBJECT IDENTIFIER')!
	if tlv_total_len(alg_id, 0)! != alg_id.len {
		return error('codec: PKCS#8 algorithm parameters must be absent')
	}
	info := lookup_oid(decode_oid_content(oid_bytes)!) or {
		return error('codec: unsupported PKCS#8 algorithm OID')
	}
	pos += tlv_total_len(body, pos)!
	octets := tlv_content(body, pos, 0x04, 'OCTET STRING (privateKey)')!
	if pos + tlv_total_len(body, pos)! != body.len {
		return error('codec: trailing data inside PrivateKeyInfo SEQUENCE')
	}
	if is_ml_kem(info.algorithm) || is_ml_dsa(info.algorithm) {
		inner := tlv_content(octets, 0, 0x30, 'SEQUENCE (PQC private key)')!
		if tlv_total_len(octets, 0)! != octets.len {
			return error('codec: trailing data inside PKCS#8 private key SEQUENCE')
		}
		seed := tlv_content(inner, 0, 0x04, 'OCTET STRING (seed)')!
		key_pos := tlv_total_len(inner, 0)!
		priv := tlv_content(inner, key_pos, 0x04, 'OCTET STRING (private key)')!
		if key_pos + tlv_total_len(inner, key_pos)! != inner.len {
			return error('codec: trailing data inside PKCS#8 private key SEQUENCE')
		}
		return validate_pkcs8_key(Pkcs8Key{
			algorithm:   info.algorithm
			seed:        seed.clone()
			private_key: priv.clone()
		})!
	}
	return validate_pkcs8_key(Pkcs8Key{
		algorithm:   info.algorithm
		seed:        []u8{}
		private_key: octets.clone()
	})!
}
