module slhdsa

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

	validate_context('ok') or { panic(err) }
	if _ := validate_context('x'.repeat(256)) {
		assert false, 'context > 255 must be rejected'
	}
}

fn test_provider_behavior() {
	$if vpqc_slhdsa_openssl ? {
		assert is_available() == true
		assert provider_name() == 'openssl-3.5-ffi'

		mut sk := generate(.sha2_128f) or { panic(err) }
		defer {
			sk.free()
		}
		mut pk := sk.public_key() or { panic(err) }
		defer {
			pk.free()
		}
		msg := 'vpqc slhdsa openssl ffi test'.bytes()
		sig := sk.sign(msg, context: 'vpqc-slh', deterministic: true) or { panic(err) }
		assert sig.len == Kind.sha2_128f.signature_size()
		assert pk.verify(sig, msg, context: 'vpqc-slh') or { panic(err) }
		assert (pk.verify(sig, msg, context: 'wrong') or { false }) == false

		mut bad_sig := sig.clone()
		bad_sig[0] ^= 0xff
		assert (pk.verify(bad_sig, msg, context: 'vpqc-slh') or { false }) == false

		if _ := public_key_from_bytes([]u8{}, .sha2_128f) {
			assert false, 'empty public key bytes must be rejected'
		}
	} $else {
		assert is_available() == false
		assert provider_name() == 'disabled-pure-v'

		if _ := generate(.sha2_128s) {
			assert false, 'expected disabled provider error without -d vpqc_slhdsa_openssl'
		}
		if _ := from_seed([]u8{len: 48}, .sha2_128s) {
			assert false, 'expected disabled provider error without -d vpqc_slhdsa_openssl'
		}
		if _ := public_key_from_bytes([]u8{len: 32}, .sha2_128s) {
			assert false, 'expected disabled provider error without -d vpqc_slhdsa_openssl'
		}
	}
}
