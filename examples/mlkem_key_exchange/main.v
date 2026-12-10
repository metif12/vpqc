module main

import vpqc.mlkem
import vpqc.subtle

fn main() {
	ek, mut dk := mlkem.keygen(.ml_kem_768) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ct, mut ss_alice := mlkem.encaps(&ek) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_alice)
	}
	mut ss_bob := mlkem.decaps(&dk, ct) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_bob)
	}

	assert ss_alice == ss_bob
	println('ML-KEM-768 key exchange OK: ek=${ek.bytes().len}B ct=${ct.len}B ss=${ss_alice.len}B')
}
