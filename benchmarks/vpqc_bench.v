module main

import time
import vpqc.envelope
import vpqc.hybrid
import vpqc.mldsa
import vpqc.mlkem
import vpqc.slhdsa
import vpqc.subtle

struct BenchResult {
	name       string
	iterations int
	total_ms   f64
	us_per_op  f64
	ops_per_s  f64
}

fn record_bench(name string, iters int, elapsed time.Duration) BenchResult {
	total_ms := f64(elapsed.nanoseconds()) / 1_000_000.0
	us_per_op := (f64(elapsed.nanoseconds()) / 1_000.0) / f64(iters)
	ops_per_s := if total_ms > 0 { f64(iters) / (total_ms / 1000.0) } else { 0.0 }
	return BenchResult{
		name:       name
		iterations: iters
		total_ms:   total_ms
		us_per_op:  us_per_op
		ops_per_s:  ops_per_s
	}
}

fn bench_mlkem(kind mlkem.Kind, warmup int, iters int) !BenchResult {
	for _ in 0 .. warmup {
		ek, mut dk := mlkem.keygen(kind)!
		ct, mut ss1 := mlkem.encaps(&ek)!
		mut ss2 := mlkem.decaps(&dk, ct)!
		assert ss1 == ss2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	sw := time.new_stopwatch()
	for _ in 0 .. iters {
		ek, mut dk := mlkem.keygen(kind)!
		ct, mut ss1 := mlkem.encaps(&ek)!
		mut ss2 := mlkem.decaps(&dk, ct)!
		if ss1 != ss2 {
			return error('mlkem benchmark verification mismatch')
		}
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	return record_bench('${kind.name()} (keygen+encaps+decaps)', iters, sw.elapsed())
}

fn bench_mldsa(kind mldsa.Kind, warmup int, iters int) !BenchResult {
	msg := 'vpqc benchmark payload 64 bytes for fips 204 signing benchmark!'.bytes()
	for _ in 0 .. warmup {
		mut sk := mldsa.generate(kind)!
		pk := sk.public_key()!
		sig := sk.sign(msg)!
		assert pk.verify(msg, sig)!
		sk.zeroize()
	}
	sw := time.new_stopwatch()
	for _ in 0 .. iters {
		mut sk := mldsa.generate(kind)!
		pk := sk.public_key()!
		sig := sk.sign(msg)!
		if !(pk.verify(msg, sig)!) {
			return error('mldsa benchmark verification failed')
		}
		sk.zeroize()
	}
	return record_bench('${kind.name()} (keygen+sign+verify)', iters, sw.elapsed())
}

fn bench_slhdsa_pure(warmup int, iters int) !BenchResult {
	msg := 'vpqc pure-v slh-dsa-shake-128f benchmark payload'.bytes()
	for _ in 0 .. warmup {
		mut sk := slhdsa.pure_generate(.shake_128f)!
		pk := sk.public_key()!
		sig := sk.sign(msg, deterministic: true)!
		assert pk.verify(sig, msg)!
		sk.zeroize()
	}
	sw := time.new_stopwatch()
	for _ in 0 .. iters {
		mut sk := slhdsa.pure_generate(.shake_128f)!
		pk := sk.public_key()!
		sig := sk.sign(msg, deterministic: true)!
		if !(pk.verify(sig, msg)!) {
			return error('slhdsa pure benchmark verification failed')
		}
		sk.zeroize()
	}
	return record_bench('Pure-V SLH-DSA-SHAKE-128f (keygen+sign+verify)', iters, sw.elapsed())
}

fn bench_hybrid(warmup int, iters int) !BenchResult {
	for _ in 0 .. warmup {
		ek, mut dk := hybrid.keygen()!
		ct, mut ss1 := hybrid.encaps(&ek)!
		mut ss2 := hybrid.decaps(&dk, ct)!
		assert ss1 == ss2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	sw := time.new_stopwatch()
	for _ in 0 .. iters {
		ek, mut dk := hybrid.keygen()!
		ct, mut ss1 := hybrid.encaps(&ek)!
		mut ss2 := hybrid.decaps(&dk, ct)!
		if ss1 != ss2 {
			return error('hybrid benchmark verification mismatch')
		}
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	return record_bench('X25519MLKEM768 (keygen+encaps+decaps)', iters, sw.elapsed())
}

fn bench_envelope(warmup int, iters int) !BenchResult {
	payload := []u8{len: 1024, init: 0x42}
	aad := 'bench-aad'.bytes()
	ek, dk := hybrid.keygen()!
	r_pub := envelope.RecipientPublicKey.for_hybrid(ek)
	mut r_sec := envelope.RecipientSecretKey.for_hybrid(dk)
	defer {
		r_sec.zeroize()
	}
	for _ in 0 .. warmup {
		env := envelope.seal(&r_pub, payload, aad: aad)!
		mut pt := envelope.open(&r_sec, &env, aad: aad)!
		assert pt.len == 1024
		subtle.zeroize(mut pt)
	}
	sw := time.new_stopwatch()
	for _ in 0 .. iters {
		env := envelope.seal(&r_pub, payload, aad: aad)!
		mut pt := envelope.open(&r_sec, &env, aad: aad)!
		if pt.len != 1024 {
			return error('envelope benchmark length mismatch')
		}
		subtle.zeroize(mut pt)
	}
	return record_bench('Envelope X25519MLKEM768 1KiB (seal+open)', iters, sw.elapsed())
}

fn main() {
	results := [
		bench_mlkem(.ml_kem_512, 10, 100) or { panic(err) },
		bench_mlkem(.ml_kem_768, 10, 100) or { panic(err) },
		bench_mlkem(.ml_kem_1024, 10, 100) or { panic(err) },
		bench_mldsa(.ml_dsa_44, 5, 40) or { panic(err) },
		bench_mldsa(.ml_dsa_65, 5, 40) or { panic(err) },
		bench_mldsa(.ml_dsa_87, 5, 40) or { panic(err) },
		bench_slhdsa_pure(1, 3) or { panic(err) },
		bench_hybrid(10, 100) or { panic(err) },
		bench_envelope(10, 100) or { panic(err) },
	]
	println('OPERATION\tITERS\tTOTAL_MS\tUS_PER_OP\tOPS_PER_SEC')
	for r in results {
		println('${r.name}\t${r.iterations}\t${r.total_ms:.2f}\t${r.us_per_op:.1f}\t${r.ops_per_s:.1f}')
	}
}
