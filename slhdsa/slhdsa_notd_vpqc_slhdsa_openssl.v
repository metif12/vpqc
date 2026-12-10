module slhdsa

const disabled_provider_err = 'slhdsa: OpenSSL 3.5+ FFI provider is not enabled in Pure-V builds; only SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-128s are available in Pure V without `-d vpqc_slhdsa_openssl`'

// PrivateKey wraps a Pure-V FIPS 205 SLH-DSA keypair (`SLH-DSA-SHAKE-128f`/`128s`) with zero `-lcrypto` linkage.
pub struct PrivateKey {
	kind Kind
mut:
	pure  PurePrivateKey
	freed bool
}

// PublicKey wraps a Pure-V FIPS 205 SLH-DSA verification key (`SLH-DSA-SHAKE-128f`/`128s`) with zero `-lcrypto` linkage.
pub struct PublicKey {
	kind Kind
	pure PurePublicKey
}

// has_openssl_provider returns false in default Pure-V builds (zero `-lcrypto` linkage).
pub fn has_openssl_provider() bool {
	return false
}

// is_available returns false for the optional OpenSSL 3.5+ FFI provider in default Pure-V builds.
// Use `is_pure_v_available()` or `is_kind_available(kind)` to check Pure-V `SHAKE-128f`/`128s` support.
pub fn is_available() bool {
	return false
}

// is_kind_available returns true for Pure-V `SLH-DSA-SHAKE-128f` and `SLH-DSA-SHAKE-128s` without OpenSSL.
pub fn is_kind_available(kind Kind) bool {
	return kind.is_pure_v_supported()
}

// provider_name returns the active SLH-DSA backend identifier (`pure-v-shake128`).
pub fn provider_name() string {
	return 'pure-v-shake128'
}

// generate creates a Pure-V SLH-DSA keypair for `shake_128f`/`shake_128s`, or returns an explicit
// capability error for variants requiring `-d vpqc_slhdsa_openssl`.
pub fn generate(kind Kind) !PrivateKey {
	if !kind.is_pure_v_supported() {
		return error(disabled_provider_err)
	}
	pure := pure_generate(kind)!
	return PrivateKey{
		kind: kind
		pure: pure
	}
}

// from_seed deterministically derives a Pure-V SLH-DSA keypair from `3 * n` seed bytes for
// `shake_128f`/`shake_128s`, or returns an explicit capability error for other variants.
pub fn from_seed(seed []u8, kind Kind) !PrivateKey {
	if !kind.is_pure_v_supported() {
		return error(disabled_provider_err)
	}
	pure := pure_from_seed(seed, kind)!
	return PrivateKey{
		kind: kind
		pure: pure
	}
}

// private_key_from_bytes decodes a `4 * n` byte Pure-V SLH-DSA private key for `shake_128f`/`shake_128s`.
pub fn private_key_from_bytes(raw []u8, kind Kind) !PrivateKey {
	if !kind.is_pure_v_supported() {
		return error(disabled_provider_err)
	}
	pure := pure_private_key_from_bytes(raw, kind)!
	return PrivateKey{
		kind: kind
		pure: pure
	}
}

// public_key_from_bytes decodes a `2 * n` byte Pure-V SLH-DSA public key for `shake_128f`/`shake_128s`.
pub fn public_key_from_bytes(raw []u8, kind Kind) !PublicKey {
	if !kind.is_pure_v_supported() {
		return error(disabled_provider_err)
	}
	pure := pure_public_key_from_bytes(raw, kind)!
	return PublicKey{
		kind: kind
		pure: pure
	}
}

// kind returns the SLH-DSA parameter set for this key handle.
pub fn (sk &PrivateKey) kind() Kind {
	return sk.kind
}

// public_key returns the corresponding verification key.
pub fn (sk &PrivateKey) public_key() !PublicKey {
	if sk.freed {
		return error('slhdsa: private key has been zeroized')
	}
	pure := sk.pure.public_key()!
	return PublicKey{
		kind: sk.kind
		pure: pure
	}
}

// sign signs `msg` using the Pure-V FIPS 205 provider.
pub fn (sk &PrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.freed {
		return error('slhdsa: private key has been zeroized')
	}
	return sk.pure.sign(msg, opts)
}

// verify verifies `sig` over `msg` using the Pure-V FIPS 205 provider.
pub fn (sk &PrivateKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	if sk.freed {
		return error('slhdsa: private key has been zeroized')
	}
	return sk.pure.verify(sig, msg, opts)
}

// free zeroizes the Pure-V private key material.
pub fn (mut sk PrivateKey) free() {
	if sk.freed {
		return
	}
	sk.pure.zeroize()
	sk.freed = true
}

// kind returns the SLH-DSA parameter set for this public key handle.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// verify verifies `sig` over `msg` using the Pure-V FIPS 205 provider.
pub fn (pk &PublicKey) verify(sig []u8, msg []u8, opts SignerOpts) !bool {
	return pk.pure.verify(sig, msg, opts)
}

// free is a no-op for Pure-V public keys.
pub fn (mut pk PublicKey) free() {}
