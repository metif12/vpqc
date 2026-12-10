module main

import vpqc.hybrid
import vpqc.subtle

fn main() {
	ek, mut dk := hybrid.keygen() or { panic(err) }
	defer {
		dk.zeroize()
	}
	ct, mut ss_sender := hybrid.encaps(&ek,
		mode: .hkdf_sha256
		info: 'vpqc-example-tls-key-share'
	) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_sender)
	}
	mut ss_receiver := hybrid.decaps(&dk, ct,
		mode: .hkdf_sha256
		info: 'vpqc-example-tls-key-share'
	) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_receiver)
	}

	assert ss_sender == ss_receiver
	println('X25519MLKEM768 hybrid KEM OK: ek=${ek.bytes().len}B ct=${ct.len}B ss=${ss_sender.len}B')
}
