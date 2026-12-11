module codec

// max_spki_der_bytes caps total SubjectPublicKeyInfo DER input size (128 KiB),
// matching the existing PEM payload cap in this package.
pub const max_spki_der_bytes = 128 * 1024

fn der_len_bytes(n int) []u8 {
	if n < 0x80 {
		return [u8(n)]
	}
	mut rev := []u8{}
	mut v := n
	for v > 0 {
		rev << u8(v & 0xff)
		v >>= 8
	}
	mut out := []u8{}
	out << u8(0x80 | rev.len)
	for i := rev.len - 1; i >= 0; i-- {
		out << rev[i]
	}
	return out
}

fn der_tlv(tag u8, content []u8) []u8 {
	mut out := []u8{cap: content.len + 5}
	out << tag
	out << der_len_bytes(content.len)
	out << content
	return out
}

fn der_seq(content []u8) []u8 {
	return der_tlv(0x30, content)
}

fn der_bitstr(content []u8) []u8 {
	mut c := []u8{cap: content.len + 1}
	c << u8(0x00)
	c << content
	return der_tlv(0x03, c)
}

// encode_oid_tlv encodes a dotted OID string as a DER OBJECT IDENTIFIER TLV.
// Returns an empty slice for malformed OID text; catalog OIDs are well-formed.
fn encode_oid_tlv(oid string) []u8 {
	parts := oid.split('.')
	if parts.len < 2 {
		return []u8{}
	}
	for p in parts {
		if p.len == 0 {
			return []u8{}
		}
		for ch in p.bytes() {
			if ch < `0` || ch > `9` {
				return []u8{}
			}
		}
	}
	mut content := []u8{}
	content << u8(parts[0].int() * 40 + parts[1].int())
	for i := 2; i < parts.len; i++ {
		mut v := parts[i].int()
		if v < 0x80 {
			content << u8(v)
		} else {
			mut newsb := []u8{}
			for v > 0 {
				newsb << u8(v & 0x7f)
				v >>= 7
			}
			for j := newsb.len - 1; j >= 0; j-- {
				b := newsb[j]
				content << if j == 0 { b } else { b | 0x80 }
			}
		}
	}
	return der_tlv(0x06, content)
}

// der_length decodes a canonical definite DER length at `pos`, returning
// (length_of_length, content_length). Rejects indefinite, non-canonical
// long-form (leading zero byte or value < 128), and out-of-bounds lengths.
fn der_length(data []u8, pos int) !(int, int) {
	if pos < 0 || pos >= data.len {
		return error('codec: truncated DER length')
	}
	first := data[pos]
	if first < 0x80 {
		return 1, int(first)
	}
	n := int(first & 0x7f)
	if n == 0 || n > 4 || n > data.len - pos - 1 || data[pos + 1] == 0 {
		return error('codec: non-canonical DER length encoding')
	}
	mut length := u64(0)
	for i in 1 .. n + 1 {
		length = length * 256 + u64(data[pos + i])
	}
	if length < 128 || length > u64(data.len - pos - 1 - n) {
		return error('codec: DER length out of bounds')
	}
	return 1 + n, int(length)
}

// tlv_total_len returns the full TLV size at `pos` after bounds checking.
fn tlv_total_len(data []u8, pos int) !int {
	if pos < 0 || pos >= data.len || data.len - pos < 2 {
		return error('codec: truncated DER TLV header')
	}
	if data[pos] & 0x1f == 0x1f {
		return error('codec: unsupported high-tag-number DER encoding')
	}
	len_len, content_len := der_length(data, pos + 1)!
	header_len := 1 + len_len
	if header_len > data.len - pos || content_len > data.len - pos - header_len {
		return error('codec: truncated DER TLV content')
	}
	return header_len + content_len
}

// tlv_content returns the content octets of the TLV at `pos`, requiring `tag`.
fn tlv_content(data []u8, pos int, tag u8, what string) ![]u8 {
	if pos < 0 || pos >= data.len || data[pos] != tag {
		return error('codec: expected DER ${what}')
	}
	total := tlv_total_len(data, pos)!
	len_len, _ := der_length(data, pos + 1)!
	return data[pos + 1 + len_len..pos + total]
}

// decode_oid_content decodes OID content octets (without tag/length) into a
// dotted string, rejecting non-canonical leading-0x80 subidentifiers.
fn decode_oid_content(content []u8) !string {
	if content.len == 0 {
		return error('codec: empty OID content')
	}
	first := int(content[0])
	mut parts := [first / 40, first % 40]
	mut i := 1
	for i < content.len {
		if content[i] == 0x80 {
			return error('codec: non-canonical OID subidentifier')
		}
		mut val := u64(0)
		for i < content.len && content[i] >= 0x80 {
			if val > u64(0x00ffffff) {
				return error('codec: OID subidentifier overflow')
			}
			val = val * 128 + u64(content[i] & 0x7f)
			i++
		}
		if i >= content.len {
			return error('codec: truncated OID subidentifier')
		}
		if val > u64(0x00ffffff) {
			return error('codec: OID subidentifier overflow')
		}
		val = val * 128 + u64(content[i])
		i++
		parts << int(val)
	}
	mut s := ''
	for idx, p in parts {
		if idx > 0 {
			s += '.'
		}
		s += p.str()
	}
	return s
}

// encode_spki encodes a raw PQC public key as ASN.1 DER SubjectPublicKeyInfo
// (`SEQUENCE { SEQUENCE { OID }, BIT STRING (0 unused bits || raw) }` with
// absent parameters, the LAMPS shape for ML-KEM/ML-DSA/SLH-DSA).
// The raw length must match the OID catalog size for `alg` exactly.
pub fn encode_spki(alg AlgorithmId, raw_public_key []u8) ![]u8 {
	info := oid_info(alg)
	if raw_public_key.len != info.public_key_size {
		return error('codec: invalid ${info.name} public key size ${raw_public_key.len}, expected ${info.public_key_size}')
	}
	alg_content := encode_oid_tlv(info.oid)
	mut content := der_seq(alg_content)
	content << der_bitstr(raw_public_key)
	return der_seq(content)
}

// parse_spki parses DER SubjectPublicKeyInfo for a catalogued PQC algorithm,
// returning the algorithm and the raw public key bytes. Parameters MUST be
// absent, the BIT STRING unused-bits byte MUST be zero, the enclosed key
// length MUST match the catalog exactly, and the input MUST be consumed
// exactly (no trailing data inside or after the outer SEQUENCE).
pub fn parse_spki(der []u8) !(AlgorithmId, []u8) {
	if der.len == 0 || der.len > max_spki_der_bytes {
		return error('codec: SPKI DER size ${der.len} out of bounds [1, ${max_spki_der_bytes}]')
	}
	body := tlv_content(der, 0, 0x30, 'SEQUENCE (SubjectPublicKeyInfo)')!
	if tlv_total_len(der, 0)! != der.len {
		return error('codec: trailing data after SubjectPublicKeyInfo SEQUENCE')
	}
	alg_id := tlv_content(body, 0, 0x30, 'SEQUENCE (AlgorithmIdentifier)')!
	oid_bytes := tlv_content(alg_id, 0, 0x06, 'OBJECT IDENTIFIER')!
	if tlv_total_len(alg_id, 0)! != alg_id.len {
		return error('codec: SPKI algorithm parameters must be absent')
	}
	oid_str := decode_oid_content(oid_bytes)!
	info := lookup_oid(oid_str) or {
		return error('codec: unsupported SPKI algorithm OID `${oid_str}`')
	}
	bs_pos := tlv_total_len(body, 0)!
	bs := tlv_content(body, bs_pos, 0x03, 'BIT STRING (subjectPublicKey)')!
	if bs_pos + tlv_total_len(body, bs_pos)! != body.len {
		return error('codec: trailing data inside SubjectPublicKeyInfo SEQUENCE')
	}
	if bs.len < 1 || bs[0] != 0 {
		return error('codec: SPKI BIT STRING unused-bits byte must be zero')
	}
	raw := bs[1..]
	if raw.len != info.public_key_size {
		return error('codec: invalid ${info.name} SPKI key size ${raw.len}, expected ${info.public_key_size}')
	}
	return info.algorithm, raw.clone()
}
