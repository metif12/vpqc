module slhdsa

import crypto.rand
import crypto.sha3
import crypto.subtle as stdsubtle
import vpqc.subtle

const adrs_wots_hash = u32(0)
const adrs_wots_pk = u32(1)
const adrs_tree = u32(2)
const adrs_fors_tree = u32(3)
const adrs_fors_roots = u32(4)
const adrs_wots_prf = u32(5)
const adrs_fors_prf = u32(6)

const pure_n = 16
const pure_w = 16
const pure_lg_w = 4
const pure_len1 = 32
const pure_len2 = 3
const pure_len = 35

struct PureParams {
	kind     Kind
	n        int
	h        int
	d        int
	hp       int
	a        int
	k        int
	m        int
	sig_size int
}

fn pure_params(kind Kind) !PureParams {
	return match kind {
		.shake_128s {
			PureParams{
				kind:     kind
				n:        16
				h:        63
				d:        7
				hp:       9
				a:        12
				k:        14
				m:        30
				sig_size: 7856
			}
		}
		.shake_128f {
			PureParams{
				kind:     kind
				n:        16
				h:        66
				d:        22
				hp:       3
				a:        6
				k:        33
				m:        34
				sig_size: 17088
			}
		}
		else {
			return error('slhdsa: Pure-V FIPS 205 supports SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-128s; ${kind.name()} requires -d vpqc_slhdsa_openssl')
		}
	}
}

// PurePrivateKey holds a 100% Pure-V FIPS 205 SLH-DSA private key (`SLH-DSA-SHAKE-128f` / `128s`).
pub struct PurePrivateKey {
	kind Kind
mut:
	raw      []u8 // 64 bytes: SK.seed || SK.prf || PK.seed || PK.root
	zeroized bool
}

// PurePublicKey holds a 100% Pure-V FIPS 205 SLH-DSA public key (`SLH-DSA-SHAKE-128f` / `128s`).
pub struct PurePublicKey {
	kind Kind
	raw  []u8 // 32 bytes: PK.seed || PK.root
}

// is_pure_v_available reports whether Pure-V FIPS 205 SLH-DSA (`SHAKE-128f` / `SHAKE-128s`) is available.
pub fn is_pure_v_available() bool {
	return true
}

// is_pure_v_supported returns true if `k` is implemented in 100% Pure V (`shake_128f` or `shake_128s`).
pub fn (k Kind) is_pure_v_supported() bool {
	return k in [.shake_128f, .shake_128s]
}

// pure_generate creates a fresh Pure-V SLH-DSA keypair using `crypto.rand.bytes`.
pub fn pure_generate(kind Kind) !PurePrivateKey {
	_ = pure_params(kind)!
	mut seed := rand.bytes(3 * pure_n)!
	defer {
		subtle.zeroize(mut seed)
	}
	return pure_from_seed(seed, kind)
}

// pure_from_seed deterministically derives a Pure-V SLH-DSA keypair from `48`-byte `seed`.
// WARNING: Deterministic seed derivation is intended for NIST KATs and reproducible tests;
// production callers should use `pure_generate`.
pub fn pure_from_seed(seed []u8, kind Kind) !PurePrivateKey {
	p := pure_params(kind)!
	if seed.len != 3 * pure_n {
		return error('slhdsa: invalid seed length ${seed.len} for ${kind.name()}, expected ${3 * pure_n}')
	}
	sk_seed := seed[0..16]
	sk_prf := seed[16..32]
	pk_seed := seed[32..48]
	pk_root := slh_keygen_root(sk_seed, pk_seed, p)

	mut raw := []u8{cap: 64}
	raw << sk_seed
	raw << sk_prf
	raw << pk_seed
	raw << pk_root
	return PurePrivateKey{
		kind: kind
		raw:  raw
	}
}

// pure_private_key_from_bytes decodes a 64-byte Pure-V SLH-DSA private key.
pub fn pure_private_key_from_bytes(raw []u8, kind Kind) !PurePrivateKey {
	_ = pure_params(kind)!
	if raw.len != 4 * pure_n {
		return error('slhdsa: invalid private key length ${raw.len} for ${kind.name()}, expected ${4 * pure_n}')
	}
	return PurePrivateKey{
		kind: kind
		raw:  raw.clone()
	}
}

// pure_public_key_from_bytes decodes a 32-byte Pure-V SLH-DSA public key.
pub fn pure_public_key_from_bytes(raw []u8, kind Kind) !PurePublicKey {
	_ = pure_params(kind)!
	if raw.len != 2 * pure_n {
		return error('slhdsa: invalid public key length ${raw.len} for ${kind.name()}, expected ${2 * pure_n}')
	}
	return PurePublicKey{
		kind: kind
		raw:  raw.clone()
	}
}

// kind returns the SLH-DSA parameter set for this Pure-V private key.
pub fn (sk &PurePrivateKey) kind() Kind {
	return sk.kind
}

// bytes returns a copy of the 64-byte private key (`SK.seed || SK.prf || PK.seed || PK.root`).
// Call `vpqc.subtle.zeroize(mut b)` after serialization.
pub fn (sk &PurePrivateKey) bytes() ![]u8 {
	if sk.zeroized {
		return error('slhdsa: private key has been zeroized')
	}
	return sk.raw.clone()
}

// public_key extracts the 32-byte Pure-V verification key.
pub fn (sk &PurePrivateKey) public_key() !PurePublicKey {
	if sk.zeroized {
		return error('slhdsa: private key has been zeroized')
	}
	return PurePublicKey{
		kind: sk.kind
		raw:  sk.raw[32..64].clone()
	}
}

// zeroize wipes the Pure-V private key material from memory.
pub fn (mut sk PurePrivateKey) zeroize() {
	if sk.zeroized {
		return
	}
	subtle.zeroize(mut sk.raw)
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this Pure-V private key.
pub fn (sk &PurePrivateKey) is_zeroized() bool {
	return sk.zeroized
}

// sign creates a FIPS 205 pure SLH-DSA signature over `msg` in 100% Pure V.
pub fn (sk &PurePrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.zeroized {
		return error('slhdsa: private key has been zeroized')
	}
	validate_context(opts.context)!
	p := pure_params(sk.kind)!
	m_prime := encode_pure_message(msg, opts.context)
	mut addrnd := if opts.deterministic {
		sk.raw[32..48].clone()
	} else {
		rand.bytes(pure_n)!
	}
	defer {
		subtle.zeroize(mut addrnd)
	}
	return slh_sign_internal(m_prime, sk.raw, addrnd, p)
}

// verify checks a signature against `msg` using this Pure-V private key's public component.
pub fn (sk &PurePrivateKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	pk := sk.public_key()!
	return pk.verify(sig, msg, opts)
}

// kind returns the SLH-DSA parameter set for this Pure-V public key.
pub fn (pk &PurePublicKey) kind() Kind {
	return pk.kind
}

// bytes returns a copy of the 32-byte encoded public key (`PK.seed || PK.root`).
pub fn (pk &PurePublicKey) bytes() []u8 {
	return pk.raw.clone()
}

// equal compares two Pure-V public keys in constant time.
pub fn (pk &PurePublicKey) equal(other &PurePublicKey) bool {
	return pk.kind == other.kind && subtle.constant_time_compare(pk.raw, other.raw) == 1
}

// verify verifies a FIPS 205 pure SLH-DSA signature against `msg` in 100% Pure V.
pub fn (pk &PurePublicKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	validate_context(opts.context)!
	p := pure_params(pk.kind)!
	if sig.len != p.sig_size || pk.raw.len != 2 * pure_n {
		return false
	}
	m_prime := encode_pure_message(msg, opts.context)
	return slh_verify_internal(m_prime, sig, pk.raw, p)
}

// FIPS 205 Algorithm 22 / 24 domain-separation prefix: 0x00 || |ctx| || ctx || M.
fn encode_pure_message(msg []u8, ctx string) []u8 {
	mut out := []u8{cap: 2 + ctx.len + msg.len}
	out << u8(0)
	out << u8(ctx.len)
	out << ctx.bytes()
	out << msg
	return out
}

// --- ADRS helpers (32 bytes, big-endian fields) ---

@[inline]
fn put_be32(mut buf []u8, off int, val u32) {
	buf[off + 0] = u8(val >> 24)
	buf[off + 1] = u8(val >> 16)
	buf[off + 2] = u8(val >> 8)
	buf[off + 3] = u8(val)
}

@[inline]
fn adrs_clone(src [32]u8) [32]u8 {
	mut out := [32]u8{}
	for i in 0 .. 32 {
		out[i] = src[i]
	}
	return out
}

@[inline]
fn adrs_set_layer(mut adrs [32]u8, layer u32) {
	adrs[0] = u8(layer >> 24)
	adrs[1] = u8(layer >> 16)
	adrs[2] = u8(layer >> 8)
	adrs[3] = u8(layer)
}

@[inline]
fn adrs_set_tree(mut adrs [32]u8, tree u64) {
	adrs[4] = 0
	adrs[5] = 0
	adrs[6] = 0
	adrs[7] = 0
	adrs[8] = u8(tree >> 56)
	adrs[9] = u8(tree >> 48)
	adrs[10] = u8(tree >> 40)
	adrs[11] = u8(tree >> 32)
	adrs[12] = u8(tree >> 24)
	adrs[13] = u8(tree >> 16)
	adrs[14] = u8(tree >> 8)
	adrs[15] = u8(tree)
}

@[inline]
fn adrs_set_type_and_clear(mut adrs [32]u8, typ u32) {
	adrs[16] = u8(typ >> 24)
	adrs[17] = u8(typ >> 16)
	adrs[18] = u8(typ >> 8)
	adrs[19] = u8(typ)
	for i in 20 .. 32 {
		adrs[i] = 0
	}
}

@[inline]
fn adrs_set_keypair(mut adrs [32]u8, kp u32) {
	adrs[20] = u8(kp >> 24)
	adrs[21] = u8(kp >> 16)
	adrs[22] = u8(kp >> 8)
	adrs[23] = u8(kp)
}

@[inline]
fn adrs_get_keypair(adrs [32]u8) u32 {
	return (u32(adrs[20]) << 24) | (u32(adrs[21]) << 16) | (u32(adrs[22]) << 8) | u32(adrs[23])
}

@[inline]
fn adrs_set_chain_or_height(mut adrs [32]u8, val u32) {
	adrs[24] = u8(val >> 24)
	adrs[25] = u8(val >> 16)
	adrs[26] = u8(val >> 8)
	adrs[27] = u8(val)
}

@[inline]
fn adrs_set_hash_or_index(mut adrs [32]u8, val u32) {
	adrs[28] = u8(val >> 24)
	adrs[29] = u8(val >> 16)
	adrs[30] = u8(val >> 8)
	adrs[31] = u8(val)
}

// --- FIPS 205 Section 11.1 SHAKE-256 tweakable hash instantiations ---

@[direct_array_access]
fn shake_prf(pk_seed []u8, sk_seed []u8, adrs [32]u8) [16]u8 {
	mut h := sha3.new_shake256()
	h.write(pk_seed)
	h.write(adrs[..])
	h.write(sk_seed)
	raw := h.read(pure_n)
	mut out := [16]u8{}
	for i in 0 .. pure_n {
		out[i] = raw[i]
	}
	return out
}

@[direct_array_access]
fn shake_f(pk_seed []u8, adrs [32]u8, m1 []u8) [16]u8 {
	mut h := sha3.new_shake256()
	h.write(pk_seed)
	h.write(adrs[..])
	h.write(m1)
	raw := h.read(pure_n)
	mut out := [16]u8{}
	for i in 0 .. pure_n {
		out[i] = raw[i]
	}
	return out
}

@[direct_array_access]
fn shake_h(pk_seed []u8, adrs [32]u8, m_left []u8, m_right []u8) [16]u8 {
	mut h := sha3.new_shake256()
	h.write(pk_seed)
	h.write(adrs[..])
	h.write(m_left)
	h.write(m_right)
	raw := h.read(pure_n)
	mut out := [16]u8{}
	for i in 0 .. pure_n {
		out[i] = raw[i]
	}
	return out
}

@[direct_array_access]
fn shake_t_flat(pk_seed []u8, adrs [32]u8, ml []u8) [16]u8 {
	mut h := sha3.new_shake256()
	h.write(pk_seed)
	h.write(adrs[..])
	h.write(ml)
	raw := h.read(pure_n)
	mut out := [16]u8{}
	for i in 0 .. pure_n {
		out[i] = raw[i]
	}
	return out
}

fn shake_prf_msg(sk_prf []u8, opt_rand []u8, msg []u8) []u8 {
	mut h := sha3.new_shake256()
	h.write(sk_prf)
	h.write(opt_rand)
	h.write(msg)
	return h.read(pure_n)
}

fn shake_h_msg(r []u8, pk_seed []u8, pk_root []u8, msg []u8, m_len int) []u8 {
	mut h := sha3.new_shake256()
	h.write(r)
	h.write(pk_seed)
	h.write(pk_root)
	h.write(msg)
	return h.read(m_len)
}

// --- FIPS 205 Algorithms 4-8: base_2b & WOTS+ ---

@[direct_array_access]
fn base_2b(x []u8, b int, out_len int) []u32 {
	mut out := []u32{len: out_len}
	mut in_idx := 0
	mut bits := 0
	mut total := u32(0)
	mask := (u32(1) << u32(b)) - 1
	for i in 0 .. out_len {
		for bits < b {
			total = (total << 8) + u32(x[in_idx])
			in_idx++
			bits += 8
		}
		bits -= b
		out[i] = (total >> u32(bits)) & mask
	}
	return out
}

fn chain(x []u8, i_start u32, steps u32, pk_seed []u8, adrs_in [32]u8) [16]u8 {
	mut tmp := [16]u8{}
	for k in 0 .. pure_n {
		tmp[k] = x[k]
	}
	mut adrs := adrs_clone(adrs_in)
	for j := i_start; j < i_start + steps; j++ {
		adrs_set_hash_or_index(mut adrs, j)
		tmp = shake_f(pk_seed, adrs, tmp[..])
	}
	return tmp
}

fn wots_message_with_checksum(msg []u8) []u32 {
	mut csum := u32(0)
	base_msg := base_2b(msg, pure_lg_w, pure_len1)
	for v in base_msg {
		csum += u32(pure_w - 1) - v
	}
	// len2 * lg_w = 12; shift = 8 - (12 mod 8) = 4
	csum <<= 4
	csum_bytes := [u8(csum >> 8), u8(csum)]
	mut full := []u32{cap: pure_len}
	full << base_msg
	full << base_2b(csum_bytes, pure_lg_w, pure_len2)
	return full
}

fn wots_pk_gen(sk_seed []u8, pk_seed []u8, adrs_in [32]u8) [16]u8 {
	mut sk_adrs := adrs_clone(adrs_in)
	kp := adrs_get_keypair(adrs_in)
	adrs_set_type_and_clear(mut sk_adrs, adrs_wots_prf)
	adrs_set_keypair(mut sk_adrs, kp)

	mut adrs := adrs_clone(adrs_in)
	mut tmp := []u8{len: pure_len * pure_n}
	for i in 0 .. pure_len {
		adrs_set_chain_or_height(mut sk_adrs, u32(i))
		mut sk_i := shake_prf(pk_seed, sk_seed, sk_adrs)
		adrs_set_chain_or_height(mut adrs, u32(i))
		pk_i := chain(sk_i[..], 0, u32(pure_w - 1), pk_seed, adrs)
		subtle.zeroize(mut sk_i[..])
		for k in 0 .. pure_n {
			tmp[i * pure_n + k] = pk_i[k]
		}
	}
	mut pk_adrs := adrs_clone(adrs_in)
	adrs_set_type_and_clear(mut pk_adrs, adrs_wots_pk)
	adrs_set_keypair(mut pk_adrs, kp)
	return shake_t_flat(pk_seed, pk_adrs, tmp)
}

fn wots_sign(msg []u8, sk_seed []u8, pk_seed []u8, adrs_in [32]u8) []u8 {
	digits := wots_message_with_checksum(msg)
	mut sk_adrs := adrs_clone(adrs_in)
	kp := adrs_get_keypair(adrs_in)
	adrs_set_type_and_clear(mut sk_adrs, adrs_wots_prf)
	adrs_set_keypair(mut sk_adrs, kp)

	mut adrs := adrs_clone(adrs_in)
	mut sig := []u8{len: pure_len * pure_n}
	for i in 0 .. pure_len {
		adrs_set_chain_or_height(mut sk_adrs, u32(i))
		mut sk_i := shake_prf(pk_seed, sk_seed, sk_adrs)
		adrs_set_chain_or_height(mut adrs, u32(i))
		sig_i := chain(sk_i[..], 0, digits[i], pk_seed, adrs)
		subtle.zeroize(mut sk_i[..])
		for k in 0 .. pure_n {
			sig[i * pure_n + k] = sig_i[k]
		}
	}
	return sig
}

fn wots_pk_from_sig(sig []u8, msg []u8, pk_seed []u8, adrs_in [32]u8) [16]u8 {
	digits := wots_message_with_checksum(msg)
	mut adrs := adrs_clone(adrs_in)
	mut tmp := []u8{len: pure_len * pure_n}
	for i in 0 .. pure_len {
		adrs_set_chain_or_height(mut adrs, u32(i))
		pk_i := chain(sig[i * pure_n..(i + 1) * pure_n], digits[i], u32(pure_w - 1) - digits[i],
			pk_seed, adrs)
		for k in 0 .. pure_n {
			tmp[i * pure_n + k] = pk_i[k]
		}
	}
	mut pk_adrs := adrs_clone(adrs_in)
	kp := adrs_get_keypair(adrs_in)
	adrs_set_type_and_clear(mut pk_adrs, adrs_wots_pk)
	adrs_set_keypair(mut pk_adrs, kp)
	return shake_t_flat(pk_seed, pk_adrs, tmp)
}

// --- FIPS 205 Algorithms 9-13: XMSS & Hypertree ---

fn xmss_node(sk_seed []u8, i u32, z int, pk_seed []u8, adrs_in [32]u8) [16]u8 {
	mut adrs := adrs_clone(adrs_in)
	if z == 0 {
		adrs_set_type_and_clear(mut adrs, adrs_wots_hash)
		adrs_set_keypair(mut adrs, i)
		return wots_pk_gen(sk_seed, pk_seed, adrs)
	}
	lnode := xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs_in)
	rnode := xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs_in)
	adrs_set_type_and_clear(mut adrs, adrs_tree)
	adrs_set_chain_or_height(mut adrs, u32(z))
	adrs_set_hash_or_index(mut adrs, i)
	return shake_h(pk_seed, adrs, lnode[..], rnode[..])
}

fn xmss_sign(msg []u8, sk_seed []u8, idx u32, pk_seed []u8, adrs_in [32]u8, hp int) []u8 {
	mut adrs := adrs_clone(adrs_in)
	adrs_set_type_and_clear(mut adrs, adrs_wots_hash)
	adrs_set_keypair(mut adrs, idx)
	sig_wots := wots_sign(msg, sk_seed, pk_seed, adrs)

	mut sig := []u8{cap: (pure_len + hp) * pure_n}
	sig << sig_wots
	for j in 0 .. hp {
		k := (idx >> u32(j)) ^ u32(1)
		node := xmss_node(sk_seed, k, j, pk_seed, adrs_in)
		sig << node[..]
	}
	return sig
}

fn xmss_pk_from_sig(idx u32, sig_xmss []u8, msg []u8, pk_seed []u8, adrs_in [32]u8, hp int) [16]u8 {
	mut adrs := adrs_clone(adrs_in)
	adrs_set_type_and_clear(mut adrs, adrs_wots_hash)
	adrs_set_keypair(mut adrs, idx)
	sig_len_wots := pure_len * pure_n
	mut node := wots_pk_from_sig(sig_xmss[..sig_len_wots], msg, pk_seed, adrs)

	adrs_set_type_and_clear(mut adrs, adrs_tree)
	for j in 0 .. hp {
		adrs_set_chain_or_height(mut adrs, u32(j + 1))
		auth_j := sig_xmss[sig_len_wots + j * pure_n..sig_len_wots + (j + 1) * pure_n]
		if ((idx >> u32(j)) & 1) == 0 {
			adrs_set_hash_or_index(mut adrs, idx >> u32(j + 1))
			node = shake_h(pk_seed, adrs, node[..], auth_j)
		} else {
			adrs_set_hash_or_index(mut adrs, (idx - 1) >> u32(j + 1))
			node = shake_h(pk_seed, adrs, auth_j, node[..])
		}
	}
	return node
}

fn ht_sign(msg []u8, sk_seed []u8, pk_seed []u8, idx_tree_in u64, idx_leaf_in u32, p PureParams) []u8 {
	mut adrs := [32]u8{}
	adrs_set_tree(mut adrs, idx_tree_in)
	mut sig_tmp := xmss_sign(msg, sk_seed, idx_leaf_in, pk_seed, adrs, p.hp)
	mut root := xmss_pk_from_sig(idx_leaf_in, sig_tmp, msg, pk_seed, adrs, p.hp)

	mut sig_ht := []u8{cap: p.d * (pure_len + p.hp) * pure_n}
	sig_ht << sig_tmp

	mut idx_tree := idx_tree_in
	leaf_mask := u32((1 << p.hp) - 1)
	for j in 1 .. p.d {
		idx_leaf := u32(idx_tree & u64(leaf_mask))
		idx_tree >>= u64(p.hp)
		adrs_set_layer(mut adrs, u32(j))
		adrs_set_tree(mut adrs, idx_tree)
		sig_tmp = xmss_sign(root[..], sk_seed, idx_leaf, pk_seed, adrs, p.hp)
		sig_ht << sig_tmp
		if j < p.d - 1 {
			root = xmss_pk_from_sig(idx_leaf, sig_tmp, root[..], pk_seed, adrs, p.hp)
		}
	}
	return sig_ht
}

fn ht_verify(msg []u8, sig_ht []u8, pk_seed []u8, idx_tree_in u64, idx_leaf_in u32, pk_root []u8, p PureParams) bool {
	xmss_len := (pure_len + p.hp) * pure_n
	if sig_ht.len != p.d * xmss_len {
		return false
	}
	mut adrs := [32]u8{}
	adrs_set_tree(mut adrs, idx_tree_in)
	mut node := xmss_pk_from_sig(idx_leaf_in, sig_ht[0..xmss_len], msg, pk_seed, adrs,
		p.hp)

	mut idx_tree := idx_tree_in
	leaf_mask := u32((1 << p.hp) - 1)
	for j in 1 .. p.d {
		idx_leaf := u32(idx_tree & u64(leaf_mask))
		idx_tree >>= u64(p.hp)
		adrs_set_layer(mut adrs, u32(j))
		adrs_set_tree(mut adrs, idx_tree)
		sig_j := sig_ht[j * xmss_len..(j + 1) * xmss_len]
		node = xmss_pk_from_sig(idx_leaf, sig_j, node[..], pk_seed, adrs, p.hp)
	}
	return stdsubtle.constant_time_compare(node[..], pk_root) == 1
}

// --- FIPS 205 Algorithms 14-17: FORS ---

fn fors_sk_gen(sk_seed []u8, pk_seed []u8, adrs_in [32]u8, idx u32) [16]u8 {
	mut sk_adrs := adrs_clone(adrs_in)
	kp := adrs_get_keypair(adrs_in)
	adrs_set_type_and_clear(mut sk_adrs, adrs_fors_prf)
	adrs_set_keypair(mut sk_adrs, kp)
	adrs_set_hash_or_index(mut sk_adrs, idx)
	return shake_prf(pk_seed, sk_seed, sk_adrs)
}

fn fors_node(sk_seed []u8, i u32, z int, pk_seed []u8, adrs_in [32]u8) [16]u8 {
	mut adrs := adrs_clone(adrs_in)
	if z == 0 {
		mut sk := fors_sk_gen(sk_seed, pk_seed, adrs_in, i)
		defer {
			subtle.zeroize(mut sk[..])
		}
		adrs_set_chain_or_height(mut adrs, 0)
		adrs_set_hash_or_index(mut adrs, i)
		return shake_f(pk_seed, adrs, sk[..])
	}
	lnode := fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs_in)
	rnode := fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs_in)
	adrs_set_chain_or_height(mut adrs, u32(z))
	adrs_set_hash_or_index(mut adrs, i)
	return shake_h(pk_seed, adrs, lnode[..], rnode[..])
}

fn fors_sign(md []u8, sk_seed []u8, pk_seed []u8, adrs_in [32]u8, p PureParams) []u8 {
	indices := base_2b(md, p.a, p.k)
	mut sig := []u8{cap: p.k * (1 + p.a) * pure_n}
	t := u32(1) << u32(p.a)
	for i in 0 .. p.k {
		mut sk := fors_sk_gen(sk_seed, pk_seed, adrs_in, u32(i) * t + indices[i])
		sig << sk[..]
		subtle.zeroize(mut sk[..])
		for j in 0 .. p.a {
			s := (indices[i] >> u32(j)) ^ u32(1)
			node := fors_node(sk_seed, u32(i) * (u32(1) << u32(p.a - j)) + s, j, pk_seed,
				adrs_in)
			sig << node[..]
		}
	}
	return sig
}

fn fors_pk_from_sig(sig_fors []u8, md []u8, pk_seed []u8, adrs_in [32]u8, p PureParams) [16]u8 {
	indices := base_2b(md, p.a, p.k)
	mut adrs := adrs_clone(adrs_in)
	t := u32(1) << u32(p.a)
	stride := (1 + p.a) * pure_n
	mut roots := []u8{len: p.k * pure_n}

	for i in 0 .. p.k {
		off := i * stride
		sk := sig_fors[off..off + pure_n]
		adrs_set_chain_or_height(mut adrs, 0)
		adrs_set_hash_or_index(mut adrs, u32(i) * t + indices[i])
		mut node := shake_f(pk_seed, adrs, sk)

		for j in 0 .. p.a {
			auth_j := sig_fors[off + (1 + j) * pure_n..off + (2 + j) * pure_n]
			adrs_set_chain_or_height(mut adrs, u32(j + 1))
			if ((indices[i] >> u32(j)) & 1) == 0 {
				val := u32(i) * (u32(1) << u32(p.a - j - 1)) + (indices[i] >> u32(j + 1))
				adrs_set_hash_or_index(mut adrs, val)
				node = shake_h(pk_seed, adrs, node[..], auth_j)
			} else {
				val := u32(i) * (u32(1) << u32(p.a - j - 1)) + (indices[i] >> u32(j + 1))
				adrs_set_hash_or_index(mut adrs, val)
				node = shake_h(pk_seed, adrs, auth_j, node[..])
			}
		}
		for k in 0 .. pure_n {
			roots[i * pure_n + k] = node[k]
		}
	}
	mut pk_adrs := adrs_clone(adrs_in)
	kp := adrs_get_keypair(adrs_in)
	adrs_set_type_and_clear(mut pk_adrs, adrs_fors_roots)
	adrs_set_keypair(mut pk_adrs, kp)
	return shake_t_flat(pk_seed, pk_adrs, roots)
}

// --- FIPS 205 Algorithms 18-20: KeyGen / Sign / Verify internals ---

fn slh_keygen_root(sk_seed []u8, pk_seed []u8, p PureParams) []u8 {
	mut adrs := [32]u8{}
	adrs_set_layer(mut adrs, u32(p.d - 1))
	root := xmss_node(sk_seed, 0, p.hp, pk_seed, adrs)
	return root[..].clone()
}

fn bytes_to_u64(b []u8) u64 {
	mut v := u64(0)
	for x in b {
		v = (v << 8) | u64(x)
	}
	return v
}

fn split_digest(digest []u8, p PureParams) ([]u8, u64, u32) {
	ka_bytes := (p.k * p.a + 7) / 8
	tree_bytes := (p.h - p.hp + 7) / 8
	leaf_bytes := (p.hp + 7) / 8

	md := digest[0..ka_bytes]
	tree_raw := digest[ka_bytes..ka_bytes + tree_bytes]
	leaf_raw := digest[ka_bytes + tree_bytes..ka_bytes + tree_bytes + leaf_bytes]

	idx_tree := bytes_to_u64(tree_raw) & ((u64(1) << u64(p.h - p.hp)) - 1)
	idx_leaf := u32(bytes_to_u64(leaf_raw) & ((u64(1) << u64(p.hp)) - 1))
	return md, idx_tree, idx_leaf
}

fn slh_sign_internal(m_prime []u8, sk []u8, addrnd []u8, p PureParams) []u8 {
	sk_seed := sk[0..16]
	sk_prf := sk[16..32]
	pk_seed := sk[32..48]
	pk_root := sk[48..64]

	r := shake_prf_msg(sk_prf, addrnd, m_prime)
	digest := shake_h_msg(r, pk_seed, pk_root, m_prime, p.m)
	md, idx_tree, idx_leaf := split_digest(digest, p)

	mut adrs := [32]u8{}
	adrs_set_tree(mut adrs, idx_tree)
	adrs_set_type_and_clear(mut adrs, adrs_fors_tree)
	adrs_set_keypair(mut adrs, idx_leaf)

	sig_fors := fors_sign(md, sk_seed, pk_seed, adrs, p)
	pk_fors := fors_pk_from_sig(sig_fors, md, pk_seed, adrs, p)
	sig_ht := ht_sign(pk_fors[..], sk_seed, pk_seed, idx_tree, idx_leaf, p)

	mut sig := []u8{cap: p.sig_size}
	sig << r
	sig << sig_fors
	sig << sig_ht
	return sig
}

fn slh_verify_internal(m_prime []u8, sig []u8, pk []u8, p PureParams) bool {
	if sig.len != p.sig_size || pk.len != 2 * pure_n {
		return false
	}
	pk_seed := pk[0..16]
	pk_root := pk[16..32]

	r := sig[0..pure_n]
	fors_len := p.k * (1 + p.a) * pure_n
	sig_fors := sig[pure_n..pure_n + fors_len]
	sig_ht := sig[pure_n + fors_len..]

	digest := shake_h_msg(r, pk_seed, pk_root, m_prime, p.m)
	md, idx_tree, idx_leaf := split_digest(digest, p)

	mut adrs := [32]u8{}
	adrs_set_tree(mut adrs, idx_tree)
	adrs_set_type_and_clear(mut adrs, adrs_fors_tree)
	adrs_set_keypair(mut adrs, idx_leaf)

	pk_fors := fors_pk_from_sig(sig_fors, md, pk_seed, adrs, p)
	return ht_verify(pk_fors[..], sig_ht, pk_seed, idx_tree, idx_leaf, pk_root, p)
}
