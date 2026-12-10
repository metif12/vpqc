module slhdsa

const disabled_provider_err = 'slhdsa: OpenSSL 3.5+ FFI provider is not enabled in Pure-V builds; recompile with `-d vpqc_slhdsa_openssl` on a host with OpenSSL >= 3.5'

// PrivateKey is a stub handle when compiled without `-d vpqc_slhdsa_openssl` (zero `-lcrypto` linkage).
pub struct PrivateKey {
	kind Kind
}

// PublicKey is a stub handle when compiled without `-d vpqc_slhdsa_openssl` (zero `-lcrypto` linkage).
pub struct PublicKey {
	kind Kind
}

// is_available returns false in default Pure-V builds (OpenSSL 3.5+ FFI not linked).
pub fn is_available() bool {
	return false
}

// provider_name returns the active SLH-DSA backend identifier (`disabled-pure-v`).
pub fn provider_name() string {
	return 'disabled-pure-v'
}

// generate returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn generate(_kind Kind) !PrivateKey {
	return error(disabled_provider_err)
}

// from_seed returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn from_seed(_seed []u8, _kind Kind) !PrivateKey {
	return error(disabled_provider_err)
}

// private_key_from_bytes returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn private_key_from_bytes(_raw []u8, _kind Kind) !PrivateKey {
	return error(disabled_provider_err)
}

// public_key_from_bytes returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn public_key_from_bytes(_raw []u8, _kind Kind) !PublicKey {
	return error(disabled_provider_err)
}

// kind returns the SLH-DSA parameter set for this key handle.
pub fn (sk &PrivateKey) kind() Kind {
	return sk.kind
}

// public_key returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn (sk &PrivateKey) public_key() !PublicKey {
	return error(disabled_provider_err)
}

// sign returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn (sk &PrivateKey) sign(_msg []u8, _opts SignerOpts) ![]u8 {
	return error(disabled_provider_err)
}

// verify returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn (sk &PrivateKey) verify(_sig []u8, _msg []u8, _opts SignerOpts) !bool {
	return error(disabled_provider_err)
}

// free is a no-op in the Pure-V stub.
pub fn (mut sk PrivateKey) free() {}

// kind returns the SLH-DSA parameter set for this public key handle.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// verify returns an explicit capability error when `-d vpqc_slhdsa_openssl` is not set.
pub fn (pk &PublicKey) verify(_sig []u8, _msg []u8, _opts SignerOpts) !bool {
	return error(disabled_provider_err)
}

// free is a no-op in the Pure-V stub.
pub fn (mut pk PublicKey) free() {}
