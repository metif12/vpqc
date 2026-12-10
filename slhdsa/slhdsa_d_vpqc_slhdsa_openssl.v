module slhdsa

import x.crypto.slhdsa as stdslhdsa

// PrivateKey wraps either a Pure-V FIPS 205 key (`SLH-DSA-SHAKE-128f`/`128s`) or an
// OpenSSL 3.5+ EVP_PKEY SLH-DSA keypair when compiled with `-d vpqc_slhdsa_openssl`.
pub struct PrivateKey {
	kind    Kind
	is_pure bool
mut:
	pure  PurePrivateKey
	inner ?stdslhdsa.PrivateKey
	freed bool
}

// PublicKey wraps either a Pure-V FIPS 205 verification key or an OpenSSL 3.5+ EVP_PKEY
// SLH-DSA verification key when compiled with `-d vpqc_slhdsa_openssl`.
pub struct PublicKey {
	kind    Kind
	is_pure bool
mut:
	pure  PurePublicKey
	inner ?stdslhdsa.PublicKey
	freed bool
}

fn (k Kind) to_std() stdslhdsa.Kind {
	return match k {
		.sha2_128s { stdslhdsa.Kind.sha2_128s }
		.sha2_128f { stdslhdsa.Kind.sha2_128f }
		.sha2_192s { stdslhdsa.Kind.sha2_192s }
		.sha2_192f { stdslhdsa.Kind.sha2_192f }
		.sha2_256s { stdslhdsa.Kind.sha2_256s }
		.sha2_256f { stdslhdsa.Kind.sha2_256f }
		.shake_128s { stdslhdsa.Kind.shake_128s }
		.shake_128f { stdslhdsa.Kind.shake_128f }
		.shake_192s { stdslhdsa.Kind.shake_192s }
		.shake_192f { stdslhdsa.Kind.shake_192f }
		.shake_256s { stdslhdsa.Kind.shake_256s }
		.shake_256f { stdslhdsa.Kind.shake_256f }
	}
}

// has_openssl_provider reports whether the optional OpenSSL 3.5+ FFI provider is compiled in.
pub fn has_openssl_provider() bool {
	return true
}

// is_available reports whether the optional OpenSSL 3.5+ FFI provider is active.
pub fn is_available() bool {
	return true
}

// is_kind_available returns true for all 12 FIPS 205 variants when `-d vpqc_slhdsa_openssl` is set.
pub fn is_kind_available(_kind Kind) bool {
	return true
}

// provider_name returns the active SLH-DSA backend identifier (`pure-v+openssl-3.5-ffi`).
pub fn provider_name() string {
	return 'pure-v+openssl-3.5-ffi'
}

// generate creates a fresh SLH-DSA keypair (using Pure V for `shake_128f`/`shake_128s` or
// OpenSSL 3.5+ FFI for all other variants).
pub fn generate(kind Kind) !PrivateKey {
	if kind.is_pure_v_supported() {
		pure := pure_generate(kind)!
		return PrivateKey{
			kind:    kind
			is_pure: true
			pure:    pure
		}
	}
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// from_seed deterministically derives an SLH-DSA keypair from `3 * n` seed bytes.
// WARNING: Intended for KATs and reproducible tests; production callers should use `generate`.
pub fn from_seed(seed []u8, kind Kind) !PrivateKey {
	expected := kind.seed_size()
	if seed.len != expected {
		return error('slhdsa: invalid seed length ${seed.len} for ${kind.name()}, expected ${expected}')
	}
	if kind.is_pure_v_supported() {
		pure := pure_from_seed(seed, kind)!
		return PrivateKey{
			kind:    kind
			is_pure: true
			pure:    pure
		}
	}
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std(), flag: 1, seed: seed)!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// private_key_from_bytes loads an encoded SLH-DSA private key (`4 * n` bytes).
pub fn private_key_from_bytes(raw []u8, kind Kind) !PrivateKey {
	expected := kind.private_key_size()
	if raw.len != expected {
		return error('slhdsa: invalid private key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	if kind.is_pure_v_supported() {
		pure := pure_private_key_from_bytes(raw, kind)!
		return PrivateKey{
			kind:    kind
			is_pure: true
			pure:    pure
		}
	}
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std(), flag: 2, priv: raw)!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// public_key_from_bytes loads an encoded SLH-DSA public key (`2 * n` bytes).
pub fn public_key_from_bytes(raw []u8, kind Kind) !PublicKey {
	expected := kind.public_key_size()
	if raw.len != expected {
		return error('slhdsa: invalid public key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	if kind.is_pure_v_supported() {
		pure := pure_public_key_from_bytes(raw, kind)!
		return PublicKey{
			kind:    kind
			is_pure: true
			pure:    pure
		}
	}
	inner := stdslhdsa.PublicKey.from_bytes(raw, kind.to_std())!
	return PublicKey{
		kind:  kind
		inner: inner
	}
}

// generate_openssl creates an SLH-DSA keypair explicitly through the OpenSSL 3.5+ FFI provider.
pub fn generate_openssl(kind Kind) !PrivateKey {
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// from_seed_openssl deterministically derives an SLH-DSA keypair through OpenSSL 3.5+ FFI.
pub fn from_seed_openssl(seed []u8, kind Kind) !PrivateKey {
	expected := kind.seed_size()
	if seed.len != expected {
		return error('slhdsa: invalid seed length ${seed.len} for ${kind.name()}, expected ${expected}')
	}
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std(), flag: 1, seed: seed)!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// public_key_from_bytes_openssl loads an encoded SLH-DSA public key explicitly via OpenSSL 3.5+ FFI.
pub fn public_key_from_bytes_openssl(raw []u8, kind Kind) !PublicKey {
	expected := kind.public_key_size()
	if raw.len != expected {
		return error('slhdsa: invalid public key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	inner := stdslhdsa.PublicKey.from_bytes(raw, kind.to_std())!
	return PublicKey{
		kind:  kind
		inner: inner
	}
}

// kind returns the SLH-DSA parameter set for this private key.
pub fn (sk &PrivateKey) kind() Kind {
	return sk.kind
}

// public_key extracts the corresponding verification key.
pub fn (sk &PrivateKey) public_key() !PublicKey {
	if sk.freed {
		return error('slhdsa: private key has been freed')
	}
	if sk.is_pure {
		pure := sk.pure.public_key()!
		return PublicKey{
			kind:    sk.kind
			is_pure: true
			pure:    pure
		}
	}
	ossl_sk := sk.inner or { return error('slhdsa: missing OpenSSL private key handle') }
	inner := ossl_sk.public_key()!
	return PublicKey{
		kind:  sk.kind
		inner: inner
	}
}

// sign creates a FIPS 205 SLH-DSA signature over `msg`.
pub fn (sk &PrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.freed {
		return error('slhdsa: private key has been freed')
	}
	validate_context(opts.context)!
	if sk.is_pure {
		return sk.pure.sign(msg, opts)
	}
	ossl_sk := sk.inner or { return error('slhdsa: missing OpenSSL private key handle') }
	det := if opts.deterministic { 1 } else { 0 }
	return ossl_sk.sign(msg, context: opts.context, deterministic: det)
}

// verify checks a signature against `msg` using this private key's public component.
pub fn (sk &PrivateKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	if sk.freed {
		return error('slhdsa: private key has been freed')
	}
	validate_context(opts.context)!
	if sig.len != sk.kind.signature_size() {
		return false
	}
	if sk.is_pure {
		return sk.pure.verify(sig, msg, opts)
	}
	ossl_sk := sk.inner or { return error('slhdsa: missing OpenSSL private key handle') }
	return ossl_sk.verify(sig, msg, context: opts.context)
}

// free releases underlying key material (zeroizing Pure-V keys or freeing OpenSSL `EVP_PKEY`).
pub fn (mut sk PrivateKey) free() {
	if sk.freed {
		return
	}
	if sk.is_pure {
		sk.pure.zeroize()
	} else if mut ossl_sk := sk.inner {
		ossl_sk.free()
	}
	sk.freed = true
}

// kind returns the SLH-DSA parameter set for this public key.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// verify checks a FIPS 205 SLH-DSA signature against `msg`.
pub fn (pk &PublicKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	if pk.freed {
		return error('slhdsa: public key has been freed')
	}
	validate_context(opts.context)!
	if sig.len != pk.kind.signature_size() {
		return false
	}
	if pk.is_pure {
		return pk.pure.verify(sig, msg, opts)
	}
	ossl_pk := pk.inner or { return error('slhdsa: missing OpenSSL public key handle') }
	return ossl_pk.verify(sig, msg, context: opts.context)
}

// free releases the underlying OpenSSL `EVP_PKEY` handle (no-op for Pure-V public keys).
pub fn (mut pk PublicKey) free() {
	if pk.freed {
		return
	}
	if !pk.is_pure {
		if mut ossl_pk := pk.inner {
			ossl_pk.free()
		}
	}
	pk.freed = true
}
