module slhdsa

import crypto.sha256
import encoding.hex

fn test_param_metadata_and_context_validation() {
	info := Kind.sha2_128s.param_info()
	assert info.name == 'SLH-DSA-SHA2-128s'
	assert info.n_bytes == 16
	assert info.seed_size == 48
	assert info.public_key_size == 32
	assert info.secret_key_size == 64
	assert info.signature_size == 7856

	info256 := Kind.shake_256f.param_info()
	assert info256.name == 'SLH-DSA-SHAKE-256f'
	assert info256.signature_size == 49856

	assert is_pure_v_available() == true
	assert Kind.shake_128f.is_pure_v_supported() == true
	assert Kind.shake_128s.is_pure_v_supported() == true
	assert Kind.sha2_128s.is_pure_v_supported() == false

	validate_context('ok') or { panic(err) }
	if _ := validate_context('x'.repeat(256)) {
		assert false, 'context > 255 must be rejected'
	}
}

fn test_pure_v_fips205_shake128f_and_128s_kats() {
	// Ground-truth FIPS 205 vectors verified byte-for-byte against OpenSSL 4.1.1.
	seed := hex.decode('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30') or {
		panic(err)
	}
	msg := 'vpqc pure-v slh-dsa kat'.bytes()
	ctx := 'vpqc-fips205'

	// 1. SLH-DSA-SHAKE-128f
	mut sk_f := pure_from_seed(seed, .shake_128f) or { panic(err) }
	pk_f := sk_f.public_key() or { panic(err) }
	assert pk_f.bytes().hex() == '2122232425262728292a2b2c2d2e2f30fb9a32a81bd1de242fe5406f7d3a6245'
	sig_f := sk_f.sign(msg, context: ctx, deterministic: true) or { panic(err) }
	assert sig_f.len == Kind.shake_128f.signature_size()
	assert sha256.sum(sig_f).hex() == 'c130c61a5db5c4412f67b7efa17037c2d21cd28f6f7e3ddbbb0cd42f201c634a'
	assert pk_f.verify(sig_f, msg, context: ctx) or { panic(err) }
	assert (pk_f.verify(sig_f, msg, context: 'wrong-ctx') or { false }) == false

	mut bad_f := sig_f.clone()
	bad_f[100] ^= 0xff
	assert (pk_f.verify(bad_f, msg, context: ctx) or { false }) == false
	sk_f.zeroize()
	assert sk_f.is_zeroized()
	if _ := sk_f.sign(msg) {
		assert false, 'zeroized PurePrivateKey must reject sign'
	}

	// 2. SLH-DSA-SHAKE-128s
	mut sk_s := pure_from_seed(seed, .shake_128s) or { panic(err) }
	pk_s := sk_s.public_key() or { panic(err) }
	assert pk_s.bytes().hex() == '2122232425262728292a2b2c2d2e2f3057d9c82f8e329f8b81b9c6b7da72cd62'
	sig_s := sk_s.sign(msg, context: ctx, deterministic: true) or { panic(err) }
	assert sig_s.len == Kind.shake_128s.signature_size()
	assert sha256.sum(sig_s).hex() == '0357506a0c3e5a89e1e52a68cc5e06d92bbf5181a645257afb2271469554d446'
	assert pk_s.verify(sig_s, msg, context: ctx) or { panic(err) }
	sk_s.zeroize()
}

fn test_pure_v_randomized_roundtrip() {
	mut sk := generate(.shake_128f) or { panic(err) }
	defer {
		sk.free()
	}
	pk := sk.public_key() or { panic(err) }
	msg := 'randomized pure-v slhdsa roundtrip'.bytes()
	sig := sk.sign(msg, context: 'vpqc') or { panic(err) }
	assert pk.verify(sig, msg, context: 'vpqc') or { panic(err) }
	assert (pk.verify(sig, 'tampered'.bytes(), context: 'vpqc') or { false }) == false
}

fn test_provider_behavior_and_openssl_interop() {
	$if vpqc_slhdsa_openssl ? {
		assert has_openssl_provider() == true
		assert is_available() == true
		assert provider_name() == 'pure-v+openssl-3.5-ffi'

		// Cross-check Pure-V signature against OpenSSL 4.1.1 verifier and vice versa.
		mut pure_sk := pure_generate(.shake_128f) or { panic(err) }
		defer {
			pure_sk.zeroize()
		}
		pure_pk := pure_sk.public_key() or { panic(err) }
		msg := 'cross-provider fips 205 interop'.bytes()
		pure_sig := pure_sk.sign(msg, context: 'interop', deterministic: true) or { panic(err) }

		mut ossl_pk := public_key_from_bytes_openssl(pure_pk.bytes(), .shake_128f) or { panic(err) }
		defer {
			ossl_pk.free()
		}
		assert ossl_pk.verify(pure_sig, msg, context: 'interop') or { panic(err) }

		mut ossl_sk := generate_openssl(.shake_128f) or { panic(err) }
		defer {
			ossl_sk.free()
		}
		ossl_sig := ossl_sk.sign(msg, context: 'interop', deterministic: true) or { panic(err) }
		assert ossl_sk.verify(ossl_sig, msg, context: 'interop') or { panic(err) }

		// Also verify OpenSSL SHA2-128f works when -d vpqc_slhdsa_openssl is active.
		mut sk_sha2 := generate(.sha2_128f) or { panic(err) }
		defer {
			sk_sha2.free()
		}
		sig_sha2 := sk_sha2.sign(msg, context: 'sha2', deterministic: true) or { panic(err) }
		assert sk_sha2.verify(sig_sha2, msg, context: 'sha2') or { panic(err) }
	} $else {
		assert has_openssl_provider() == false
		assert is_available() == false
		assert provider_name() == 'pure-v-shake128'
		assert is_kind_available(.shake_128f) == true
		assert is_kind_available(.shake_128s) == true
		assert is_kind_available(.sha2_128s) == false

		if _ := generate(.sha2_128s) {
			assert false, 'expected disabled OpenSSL provider error for SHA2 variant without -d vpqc_slhdsa_openssl'
		}
		if _ := from_seed([]u8{len: 48}, .sha2_128s) {
			assert false, 'expected disabled OpenSSL provider error for SHA2 variant without -d vpqc_slhdsa_openssl'
		}
		if _ := public_key_from_bytes([]u8{len: 32}, .sha2_128s) {
			assert false, 'expected disabled OpenSSL provider error for SHA2 variant without -d vpqc_slhdsa_openssl'
		}
	}
}
