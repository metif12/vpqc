module slhdsa

import x.crypto.slhdsa as stdslhdsa

// PrivateKey wraps an OpenSSL 3.5+ EVP_PKEY SLH-DSA keypair (NOT Pure V).
pub struct PrivateKey {
	kind Kind
mut:
	inner stdslhdsa.PrivateKey
	freed bool
}

// PublicKey wraps an OpenSSL 3.5+ EVP_PKEY SLH-DSA verification key (NOT Pure V).
pub struct PublicKey {
	kind Kind
mut:
	inner stdslhdsa.PublicKey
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

// is_available returns true when compiled with `-d vpqc_slhdsa_openssl` (OpenSSL 3.5+ FFI).
pub fn is_available() bool {
	return true
}

// provider_name returns the active SLH-DSA backend identifier (`openssl-3.5-ffi`).
pub fn provider_name() string {
	return 'openssl-3.5-ffi'
}

// generate creates a fresh SLH-DSA keypair via OpenSSL 3.5+ `EVP_PKEY_Q_keygen`.
pub fn generate(kind Kind) !PrivateKey {
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// from_seed deterministically derives an SLH-DSA keypair from `3 * n` seed bytes via OpenSSL FFI.
// WARNING: Intended for KATs and reproducible tests; production callers should use `generate`.
pub fn from_seed(seed []u8, kind Kind) !PrivateKey {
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

// private_key_from_bytes loads an encoded SLH-DSA private key (`4 * n` bytes) via OpenSSL FFI.
pub fn private_key_from_bytes(raw []u8, kind Kind) !PrivateKey {
	expected := kind.private_key_size()
	if raw.len != expected {
		return error('slhdsa: invalid private key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	inner := stdslhdsa.PrivateKey.new(kind: kind.to_std(), flag: 2, priv: raw)!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// public_key_from_bytes loads an encoded SLH-DSA public key (`2 * n` bytes) via OpenSSL FFI.
pub fn public_key_from_bytes(raw []u8, kind Kind) !PublicKey {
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
	inner := sk.inner.public_key()!
	return PublicKey{
		kind:  sk.kind
		inner: inner
	}
}

// sign creates a FIPS 205 SLH-DSA signature over `msg` via OpenSSL 3.5+ FFI.
pub fn (sk &PrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.freed {
		return error('slhdsa: private key has been freed')
	}
	validate_context(opts.context)!
	det := if opts.deterministic { 1 } else { 0 }
	return sk.inner.sign(msg, context: opts.context, deterministic: det)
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
	return sk.inner.verify(sig, msg, context: opts.context)
}

// free releases the underlying OpenSSL `EVP_PKEY` handle.
pub fn (mut sk PrivateKey) free() {
	if sk.freed {
		return
	}
	sk.inner.free()
	sk.freed = true
}

// kind returns the SLH-DSA parameter set for this public key.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// verify checks a FIPS 205 SLH-DSA signature against `msg` via OpenSSL 3.5+ FFI.
pub fn (pk &PublicKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	if pk.freed {
		return error('slhdsa: public key has been freed')
	}
	validate_context(opts.context)!
	if sig.len != pk.kind.signature_size() {
		return false
	}
	return pk.inner.verify(sig, msg, context: opts.context)
}

// free releases the underlying OpenSSL `EVP_PKEY` handle.
pub fn (mut pk PublicKey) free() {
	if pk.freed {
		return
	}
	pk.inner.free()
	pk.freed = true
}
