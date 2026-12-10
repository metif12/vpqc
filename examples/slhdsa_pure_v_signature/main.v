module main

import vpqc.slhdsa

fn main() {
	mut sk := slhdsa.pure_generate(.shake_128f) or { panic(err) }
	defer {
		sk.zeroize()
	}
	pk := sk.public_key() or { panic(err) }
	msg := 'Stateless hash-based FIPS 205 signature in 100% Pure V'.bytes()
	sig := sk.sign(msg, context: 'vpqc-fips205', deterministic: true) or { panic(err) }
	ok := pk.verify(sig, msg, context: 'vpqc-fips205') or { panic(err) }
	assert ok

	println('Pure-V SLH-DSA-SHAKE-128f OK: pk=${pk.bytes().len}B sig=${sig.len}B openssl_ffi=${slhdsa.has_openssl_provider()}')
}
