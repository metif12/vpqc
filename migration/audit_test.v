module migration

import json2
import os

fn test_classify_algorithm_categories() {
	rsa := classify_algorithm('RSA-2048') or { panic('expected classification') }
	assert rsa.classification == .quantum_vulnerable
	assert rsa.classification.label() == 'quantum-vulnerable'

	ecdsa := classify_algorithm('crypto.ecdsa') or { panic('expected classification') }
	assert ecdsa.classification == .quantum_vulnerable

	ed := classify_algorithm('crypto.ed25519') or { panic('expected classification') }
	assert ed.classification == .quantum_vulnerable

	x := classify_algorithm('x.crypto.curve25519') or { panic('expected classification') }
	assert x.classification == .quantum_vulnerable

	aes128 := classify_algorithm('AES-128') or { panic('expected classification') }
	assert aes128.classification == .quantum_weakened

	sha1 := classify_algorithm('crypto.sha1') or { panic('expected classification') }
	assert sha1.classification == .quantum_weakened

	mlkem := classify_algorithm('ML-KEM-768') or { panic('expected classification') }
	assert mlkem.classification == .pqc_standardized

	mldsa := classify_algorithm('ML-DSA-65') or { panic('expected classification') }
	assert mldsa.classification == .pqc_standardized

	slhdsa := classify_algorithm('SLH-DSA-SHA2-128s') or { panic('expected classification') }
	assert slhdsa.classification == .pqc_standardized

	hyb := classify_algorithm('X25519MLKEM768') or { panic('expected classification') }
	assert hyb.classification == .hybrid_recommended

	assert classify_algorithm('unknown-non-crypto-token') == none
}

fn test_scan_source_vmod_and_reports() {
	src := '
import crypto.ecdsa
import x.crypto.curve25519
import crypto.sha1
import vpqc.hybrid
import vpqc.mldsa
'
	mut findings := scan_source_text('app/net.v', src)
	vmod_findings := scan_vmod("Module {\n\tname: 'sample'\n\tdependencies: ['openssl']\n}")
	findings << vmod_findings

	report := build_report('sample-service', findings)
	assert report.summary.quantum_vulnerable >= 3
	assert report.summary.quantum_weakened == 1
	assert report.summary.hybrid_recommended == 1
	assert report.summary.pqc_standardized == 1
	assert report.summary.migration_required == true

	json_str := report.to_json()
	decoded := json2.decode[InventoryReport](json_str) or { panic(err) }
	assert decoded.summary.total == report.summary.total
	assert decoded.target == 'sample-service'

	md := report.to_markdown()
	assert md.contains('NIST IR 8547')
	assert md.contains('quantum-vulnerable')
	assert md.contains('hybrid-recommended')
	assert md.contains('pqc-standardized')
}

fn test_scan_directory() {
	tmp_dir := os.join_path(os.temp_dir(), 'vpqc_migration_scan_test')
	os.rmdir_all(tmp_dir) or {}
	os.mkdir_all(tmp_dir) or { panic(err) }
	os.mkdir_all(os.join_path(tmp_dir, 'node_modules')) or { panic(err) }
	os.mkdir_all(os.join_path(tmp_dir, '.git')) or { panic(err) }
	defer {
		os.rmdir_all(tmp_dir) or {}
	}

	os.write_file(os.join_path(tmp_dir, 'v.mod'), "Module {\n\tname: 'demo'\n\tdependencies: []\n}\n") or {
		panic(err)
	}
	os.write_file(os.join_path(tmp_dir, 'main.v'), 'import vpqc.mlkem\nimport crypto.ed25519\n') or {
		panic(err)
	}
	// Should be skipped cleanly:
	os.write_file(os.join_path(tmp_dir, 'node_modules', 'ignored.v'), 'import crypto.rsa\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tmp_dir, '.git', 'ignored.v'), 'import crypto.rsa\n') or {
		panic(err)
	}

	report := scan_directory(tmp_dir, 100) or { panic(err) }
	assert report.summary.files_scanned == 2
	assert report.summary.truncated == false
	assert report.summary.pqc_standardized == 1
	assert report.summary.quantum_vulnerable == 1
	assert report.summary.migration_required == true
	assert report.findings[0].v_snippet.len > 0

	// Bounded max_files check
	bounded := scan_directory(tmp_dir, 1) or { panic(err) }
	assert bounded.summary.files_scanned == 1
	assert bounded.summary.truncated == true

	if _ := scan_directory(tmp_dir, 0) {
		assert false, 'max_files <= 0 must return error'
	}
	if _ := scan_directory(os.join_path(tmp_dir, 'nonexistent'), 10) {
		assert false, 'missing directory must return error'
	}
}

fn test_scan_directory_skips_symlinks_and_bounds_depth() {
	tmp_dir := os.join_path(os.temp_dir(), 'vpqc_migration_symlink_depth_test')
	os.rmdir_all(tmp_dir) or {}
	os.mkdir_all(tmp_dir) or { panic(err) }
	defer {
		os.rmdir_all(tmp_dir) or {}
	}

	os.write_file(os.join_path(tmp_dir, 'root.v'), 'import vpqc.mlkem\n') or { panic(err) }
	// Self-referential directory symlink cycle must be skipped without infinite recursion.
	os.symlink(tmp_dir, os.join_path(tmp_dir, 'loop_dir')) or {}

	// Nested directories exceeding max_scan_depth must trigger `truncated = true`.
	mut deep := tmp_dir
	for i in 0 .. max_scan_depth + 2 {
		deep = os.join_path(deep, 'd${i}')
	}
	os.mkdir_all(deep) or { panic(err) }
	os.write_file(os.join_path(deep, 'too_deep.v'), 'import crypto.rsa\n') or { panic(err) }

	report := scan_directory(tmp_dir, 1000) or { panic(err) }
	assert report.summary.files_scanned == 1
	assert report.summary.truncated == true
	assert report.summary.quantum_vulnerable == 0
}

fn test_rsa_variants_and_non_false_positive_regression() {
	for tok in ['RSA', 'RSA-1024', 'RSA-3072', 'RSA-4096', 'RSA-OAEP'] {
		assessment := classify_algorithm(tok) or {
			assert false, 'expected quantum-vulnerable classification for ${tok}'
			return
		}
		assert assessment.classification == .quantum_vulnerable
		assert assessment.primitive == 'RSA'
	}

	// Ensure common English words containing "rsa" substring are NOT misclassified as RSA.
	for non_crypto in ['universal', 'parse_config', 'cursor', 'rehearsal'] {
		assert classify_algorithm(non_crypto) == none
	}

	json_cfg := '{\n  "kex": ["RSA-4096", "ML-KEM-768"],\n  "sig": ["ECDSA", "ML-DSA-65"],\n  "hash": ["SHA-1", "SHA-256"]\n}\n'
	findings := scan_source_text('config/algorithms.json', json_cfg)
	report := build_report('mock-json', findings)
	assert report.summary.quantum_vulnerable >= 2
	assert report.summary.quantum_weakened >= 1
	assert report.summary.pqc_standardized >= 2
	assert report.summary.migration_required == true
}
