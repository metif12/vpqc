module codec

import vpqc.subtle

// max_pkcs8_der_bytes caps total PKCS#8 PrivateKeyInfo DER input size (128 KiB),
// matching the existing PEM payload cap in this package.
pub const max_pkcs8_der_bytes = 128 * 1024

// Pkcs8Key holds the components of a PKCS#8 PrivateKeyInfo for a catalogued
// PQC algorithm.
// - For ML-KEM and ML-DSA (RFC 9881 / RFC 9935 `CHOICE`), `seed` carries the
//   seed (`64`-byte `d || z` for ML-KEM, `32`-byte seed for ML-DSA) and
//   `private_key` carries the expanded private key; either or both may be
//   populated depending on whether the `seed [0]`, `expandedKey`, or `both`
//   CHOICE arm was used. When `both` is parsed from untrusted input, callers
//   MUST derive/verify seed-to-expanded-key consistency before trusting
//   `private_key`.
// - For SLH-DSA, `seed` is empty and `private_key` carries the FIPS 205
//   `4*n`-byte secret key (`SK.seed || SK.prf || PK.seed || PK.root`).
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

fn expected_pkcs8_seed_size(alg AlgorithmId) int {
	if is_ml_kem(alg) {
		return 64
	}
	if is_ml_dsa(alg) {
		return 32
	}
	return 0
}

fn validate_pkcs8_key(key Pkcs8Key) !Pkcs8Key {
	info := oid_info(key.algorithm)
	seed_size := expected_pkcs8_seed_size(key.algorithm)
	if seed_size > 0 {
		if key.seed.len == 0 && key.private_key.len == 0 {
			return error('codec: ${info.name} PKCS#8 key requires seed and/or private_key')
		}
		if key.seed.len != 0 && key.seed.len != seed_size {
			return error('codec: ${info.name} PKCS#8 seed must be ${seed_size} bytes, got ${key.seed.len}')
		}
		if key.private_key.len != 0 && key.private_key.len != info.private_key_size {
			return error('codec: invalid ${info.name} private key size ${key.private_key.len}, expected ${info.private_key_size}')
		}
		return key
	}
	if key.seed.len != 0 {
		return error('codec: SLH-DSA PKCS#8 private key carries no separate seed component')
	}
	if key.private_key.len != info.private_key_size {
		return error('codec: invalid ${info.name} private key size ${key.private_key.len}, expected ${info.private_key_size}')
	}
	return key
}

// encode_pkcs8 encodes a PQC private key as PKCS#8 PrivateKeyInfo DER
// (`SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }`, absent
// parameters). For ML-KEM and ML-DSA (RFC 9881 / RFC 9935), the inner
// `privateKey` `CHOICE` arm is selected by which fields of `key` are
// non-empty: `seed`-only encodes `seed [0] IMPLICIT OCTET STRING` (`0x80`,
// IETF-recommended), `private_key`-only encodes `expandedKey OCTET STRING`
// (`0x04`), and both non-empty encodes
// `both SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }` (`0x30`).
// For SLH-DSA, `seed` must be empty and the outer `OCTET STRING` carries the
// FIPS 205 `4*n`-byte secret key (`SK.seed || SK.prf || PK.seed || PK.root`).
pub fn encode_pkcs8(key Pkcs8Key) ![]u8 {
	checked := validate_pkcs8_key(key)!
	info := oid_info(checked.algorithm)
	mut inner := []u8{}
	defer {
		subtle.zeroize(mut inner)
	}
	mut inner_content := []u8{}
	defer {
		subtle.zeroize(mut inner_content)
	}
	mut seed_tlv := []u8{}
	defer {
		subtle.zeroize(mut seed_tlv)
	}
	mut key_tlv := []u8{}
	defer {
		subtle.zeroize(mut key_tlv)
	}
	if is_ml_kem(checked.algorithm) || is_ml_dsa(checked.algorithm) {
		if checked.seed.len > 0 && checked.private_key.len > 0 {
			seed_tlv = der_tlv(0x04, checked.seed)
			key_tlv = der_tlv(0x04, checked.private_key)
			inner_content << seed_tlv
			inner_content << key_tlv
			inner = der_seq(inner_content)
		} else if checked.seed.len > 0 {
			inner = der_tlv(0x80, checked.seed)
		} else {
			inner = der_tlv(0x04, checked.private_key)
		}
	} else {
		inner = checked.private_key.clone()
	}
	mut body := der_tlv(0x02, [u8(0x00)])
	defer {
		subtle.zeroize(mut body)
	}
	body << der_seq(encode_oid_tlv(info.oid))
	mut priv_tlv := der_tlv(0x04, inner)
	defer {
		subtle.zeroize(mut priv_tlv)
	}
	body << priv_tlv
	return der_seq(body)
}

// parse_pkcs8 parses PKCS#8 PrivateKeyInfo DER for a catalogued PQC
// algorithm into its seed/key components, supporting all three RFC 9881 /
// RFC 9935 `CHOICE` arms (`seed [0]`, `expandedKey`, and `both`) for
// ML-KEM and ML-DSA, and the `4*n`-byte `SK.seed || SK.prf || PK.seed || PK.root`
// secret key for SLH-DSA. The version MUST be 0, parameters MUST be absent,
// component sizes MUST match the catalog/algorithm sizes exactly, and the
// input MUST be consumed exactly. When `both` is parsed from untrusted input,
// callers MUST derive/verify seed-to-expanded-key consistency before trusting
// `private_key`.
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
	mut seed_out := []u8{}
	mut priv_out := []u8{}
	mut ok := false
	defer {
		if !ok {
			subtle.zeroize(mut seed_out)
			subtle.zeroize(mut priv_out)
		}
	}
	if is_ml_kem(info.algorithm) || is_ml_dsa(info.algorithm) {
		if octets.len == 0 {
			return error('codec: empty PKCS#8 PQC privateKey')
		}
		if tlv_total_len(octets, 0)! != octets.len {
			return error('codec: trailing data inside PKCS#8 private key')
		}
		seed_size := expected_pkcs8_seed_size(info.algorithm)
		match octets[0] {
			0x80 {
				seed := tlv_content(octets, 0, 0x80, 'context [0] IMPLICIT OCTET STRING (seed)')!
				if seed.len != seed_size {
					return error('codec: ${info.name} PKCS#8 seed must be ${seed_size} bytes, got ${seed.len}')
				}
				seed_out = seed.clone()
			}
			0x04 {
				priv := tlv_content(octets, 0, 0x04, 'OCTET STRING (expandedKey)')!
				if priv.len != info.private_key_size {
					return error('codec: invalid ${info.name} private key size ${priv.len}, expected ${info.private_key_size}')
				}
				priv_out = priv.clone()
			}
			0x30 {
				inner := tlv_content(octets, 0, 0x30, 'SEQUENCE (PQC private key)')!
				seed := tlv_content(inner, 0, 0x04, 'OCTET STRING (seed)')!
				if seed.len != seed_size {
					return error('codec: ${info.name} PKCS#8 seed must be ${seed_size} bytes, got ${seed.len}')
				}
				key_pos := tlv_total_len(inner, 0)!
				priv := tlv_content(inner, key_pos, 0x04, 'OCTET STRING (private key)')!
				if priv.len != info.private_key_size {
					return error('codec: invalid ${info.name} private key size ${priv.len}, expected ${info.private_key_size}')
				}
				if key_pos + tlv_total_len(inner, key_pos)! != inner.len {
					return error('codec: trailing data inside PKCS#8 private key SEQUENCE')
				}
				seed_out = seed.clone()
				priv_out = priv.clone()
			}
			else {
				return error('codec: unsupported PKCS#8 PQC privateKey CHOICE tag 0x${octets[0]:02x}')
			}
		}
	} else {
		priv_out = octets.clone()
	}
	validated := validate_pkcs8_key(Pkcs8Key{
		algorithm:   info.algorithm
		seed:        seed_out
		private_key: priv_out
	})!
	ok = true
	return validated
}
