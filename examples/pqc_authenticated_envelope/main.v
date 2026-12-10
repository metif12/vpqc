module main

import vpqc.envelope
import vpqc.hybrid
import vpqc.mldsa
import vpqc.subtle

fn main() {
	hek, hdk := hybrid.keygen() or { panic(err) }
	r_pub := envelope.RecipientPublicKey.for_hybrid(hek)
	mut r_sec := envelope.RecipientSecretKey.for_hybrid(hdk)
	defer {
		r_sec.zeroize()
	}

	mut sender_sk := mldsa.generate(.ml_dsa_65) or { panic(err) }
	defer {
		sender_sk.zeroize()
	}
	sender_pk := sender_sk.public_key() or { panic(err) }

	aad := 'channel=vpqc-demo;version=1'.bytes()
	secret_msg := 'Confidential post-quantum telemetry packet'.bytes()

	env := envelope.seal(&r_pub, secret_msg, aad: aad, signer: &sender_sk) or { panic(err) }
	wire := env.to_bytes()
	parsed := envelope.envelope_from_bytes(wire) or { panic(err) }

	mut opened := envelope.open(&r_sec, &parsed,
		aad:               aad
		expected_signer:   &sender_pk
		require_signature: true
	) or { panic(err) }
	defer {
		subtle.zeroize(mut opened)
	}

	assert opened == secret_msg
	println('PQC Authenticated Envelope OK: wire=${wire.len}B payload=${opened.len}B')
}
