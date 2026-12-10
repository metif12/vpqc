module main

import vpqc.codec
import vpqc.mldsa

fn main() {
	mut sk := mldsa.generate(.ml_dsa_65) or { panic(err) }
	defer {
		sk.zeroize()
	}
	pk := sk.public_key() or { panic(err) }
	pem_pk := codec.encode_public_key_pem(.ml_dsa_65, pk.bytes()) or { panic(err) }
	decoded_pk_bytes := codec.decode_public_key_pem(pem_pk, .ml_dsa_65) or { panic(err) }
	pk_reloaded := mldsa.public_key_from_bytes(decoded_pk_bytes, .ml_dsa_65) or { panic(err) }

	doc := 'Contract v0.2.0 approved for post-quantum release.'.bytes()
	sig := sk.sign(doc, context: 'vpqc-doc-v1') or { panic(err) }
	ok := pk_reloaded.verify(doc, sig, context: 'vpqc-doc-v1') or { panic(err) }
	assert ok

	println('ML-DSA-65 signed document OK: pk=${pk.bytes().len}B sig=${sig.len}B verified=${ok}')
}
