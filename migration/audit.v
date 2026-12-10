module migration

import json2
import os
import strings

// Classification categorizes cryptographic algorithms per NIST IR 8547 and SP 800-227.
pub enum Classification {
	quantum_vulnerable
	quantum_weakened
	pqc_standardized
	hybrid_recommended
}

// label returns the canonical kebab-case classification tag.
pub fn (c Classification) label() string {
	return match c {
		.quantum_vulnerable { 'quantum-vulnerable' }
		.quantum_weakened { 'quantum-weakened' }
		.pqc_standardized { 'pqc-standardized' }
		.hybrid_recommended { 'hybrid-recommended' }
	}
}

// AlgorithmAssessment captures the post-quantum posture of an algorithm identifier.
pub struct AlgorithmAssessment {
pub:
	primitive      string
	classification Classification
	nist_reference string
	recommendation string
	v_snippet      string
}

// Finding represents a single detected cryptographic usage in source code or manifests.
pub struct Finding {
pub:
	source         string
	line           int
	primitive      string
	classification string
	nist_reference string
	recommendation string
	v_snippet      string
}

// Summary aggregates finding counts across NIST IR 8547 risk categories.
pub struct Summary {
pub:
	total              int
	quantum_vulnerable int
	quantum_weakened   int
	pqc_standardized   int
	hybrid_recommended int
	migration_required bool
	files_scanned      int
	truncated          bool
}

// InventoryReport holds all cryptographic inventory findings for a scanned target.
pub struct InventoryReport {
pub:
	target   string
	standard string = 'NIST IR 8547 / NIST SP 800-227'
	findings []Finding
	summary  Summary
}

struct PatternRule {
	tokens         []string
	primitive      string
	classification Classification
	nist_reference string
	recommendation string
	v_snippet      string
}

const pattern_rules = [
	// Hybrid KEMs (check before standalone ML-KEM / X25519 tokens)
	PatternRule{
		tokens:         ['x25519mlkem768', 'x25519_mlkem768', 'x25519+ml-kem-768', 'vpqc.hybrid']
		primitive:      'X25519MLKEM768'
		classification: .hybrid_recommended
		nist_reference: 'NIST SP 800-227 / IETF draft-ietf-tls-ecdhe-mlkem'
		recommendation: 'Retain hybrid X25519+ML-KEM-768 transition profile and monitor pure-PQC policy milestones.'
		v_snippet:      'import vpqc.hybrid; ek, dk := hybrid.keygen()!'
	},
	PatternRule{
		tokens:         ['secp256r1mlkem768', 'p256_mlkem768']
		primitive:      'SecP256r1MLKEM768'
		classification: .hybrid_recommended
		nist_reference: 'NIST SP 800-227'
		recommendation: 'Retain hybrid ECDHE+ML-KEM-768 transition profile.'
		v_snippet:      'import vpqc.hybrid; ek, dk := hybrid.keygen()!'
	},
	// Standardized PQC
	PatternRule{
		tokens:         ['ml-kem-1024', 'ml_kem_1024', 'mlkem1024']
		primitive:      'ML-KEM-1024'
		classification: .pqc_standardized
		nist_reference: 'FIPS 203 / NIST SP 800-227'
		recommendation: 'Compliant Category 5 KEM; enforce encapsulation key modulus checks and implicit rejection.'
		v_snippet:      'import vpqc.mlkem; ek, dk := mlkem.keygen(.ml_kem_1024)!'
	},
	PatternRule{
		tokens:         ['ml-kem-768', 'ml_kem_768', 'mlkem768', 'vpqc.mlkem']
		primitive:      'ML-KEM-768'
		classification: .pqc_standardized
		nist_reference: 'FIPS 203 / NIST SP 800-227'
		recommendation: 'Compliant Category 3 KEM; enforce encapsulation key modulus checks and implicit rejection.'
		v_snippet:      'import vpqc.mlkem; ek, dk := mlkem.keygen(.ml_kem_768)!'
	},
	PatternRule{
		tokens:         ['ml-kem-512', 'ml_kem_512', 'mlkem512']
		primitive:      'ML-KEM-512'
		classification: .pqc_standardized
		nist_reference: 'FIPS 203 / NIST SP 800-227'
		recommendation: 'Compliant Category 1 KEM; consider ML-KEM-768 for new long-lived confidentiality targets.'
		v_snippet:      'import vpqc.mlkem; ek, dk := mlkem.keygen(.ml_kem_512)!'
	},
	PatternRule{
		tokens:         ['ml-dsa-87', 'ml_dsa_87', 'mldsa87']
		primitive:      'ML-DSA-87'
		classification: .pqc_standardized
		nist_reference: 'FIPS 204'
		recommendation: 'Compliant Category 5 post-quantum signature scheme.'
		v_snippet:      'import vpqc.mldsa; sk := mldsa.generate(.ml_dsa_87)!'
	},
	PatternRule{
		tokens:         ['ml-dsa-65', 'ml_dsa_65', 'mldsa65', 'x.crypto.mldsa', 'vpqc.mldsa']
		primitive:      'ML-DSA-65'
		classification: .pqc_standardized
		nist_reference: 'FIPS 204'
		recommendation: 'Compliant Category 3 post-quantum signature scheme.'
		v_snippet:      'import vpqc.mldsa; sk := mldsa.generate(.ml_dsa_65)!'
	},
	PatternRule{
		tokens:         ['ml-dsa-44', 'ml_dsa_44', 'mldsa44']
		primitive:      'ML-DSA-44'
		classification: .pqc_standardized
		nist_reference: 'FIPS 204'
		recommendation: 'Compliant Category 2 post-quantum signature scheme.'
		v_snippet:      'import vpqc.mldsa; sk := mldsa.generate(.ml_dsa_44)!'
	},
	PatternRule{
		tokens:         ['slh-dsa', 'slh_dsa', 'slhdsa', 'x.crypto.slhdsa', 'vpqc.slhdsa']
		primitive:      'SLH-DSA'
		classification: .pqc_standardized
		nist_reference: 'FIPS 205'
		recommendation: 'Compliant stateless hash-based signature; SHAKE-128f/128s run in Pure V via vpqc.slhdsa.'
		v_snippet:      'import vpqc.slhdsa; sk := slhdsa.pure_generate(.shake_128f)!'
	},
	// Quantum-vulnerable classical asymmetric primitives (Shor's algorithm)
	PatternRule{
		tokens:         ['rsa-1024', 'rsa-2048', 'rsa-3072', 'rsa-4096', 'rsa1024', 'rsa2048',
			'rsa3072', 'rsa4096', 'rsa_1024', 'rsa_2048', 'rsa_3072', 'rsa_4096', 'rsa-oaep', 'rsa_oaep',
			'rsa-pss', 'rsa_pss', 'rsa-pkcs1', 'rsa_pkcs1', 'crypto.rsa', 'rsaes', 'rsassa', 'rsa']
		primitive:      'RSA'
		classification: .quantum_vulnerable
		nist_reference: 'NIST IR 8547'
		recommendation: 'Replace RSA key exchange with ML-KEM-768 / X25519MLKEM768 and signatures with ML-DSA-65 or SLH-DSA.'
		v_snippet:      'import vpqc.mlkem; import vpqc.mldsa // ek, dk := mlkem.keygen(.ml_kem_768)!'
	},
	PatternRule{
		tokens:         ['crypto.ecdsa', 'ecdsa', 'secp256r1', 'prime256v1', 'p-256', 'p-384',
			'secp256k1']
		primitive:      'ECDSA/ECDH'
		classification: .quantum_vulnerable
		nist_reference: 'NIST IR 8547'
		recommendation: 'Migrate ECDSA signatures to ML-DSA-65 (FIPS 204) and ECDHE key exchange to X25519MLKEM768.'
		v_snippet:      'import vpqc.mldsa; import vpqc.hybrid // sk := mldsa.generate(.ml_dsa_65)!'
	},
	PatternRule{
		tokens:         ['crypto.ed25519', 'ed25519', 'ed448']
		primitive:      'Ed25519/Ed448'
		classification: .quantum_vulnerable
		nist_reference: 'NIST IR 8547'
		recommendation: 'Migrate EdDSA signatures to ML-DSA-44/65 (FIPS 204) or hybrid Ed25519+ML-DSA-65 signatures.'
		v_snippet:      'import vpqc.hybrid // sk := hybrid.generate_sig_keypair()!'
	},
	PatternRule{
		tokens:         ['x.crypto.curve25519', 'curve25519', 'x25519', 'x448']
		primitive:      'X25519/Curve25519'
		classification: .quantum_vulnerable
		nist_reference: 'NIST IR 8547 / NIST SP 800-227'
		recommendation: 'Upgrade standalone X25519 key agreement to vpqc.hybrid (X25519MLKEM768) or ML-KEM-768.'
		v_snippet:      'import vpqc.hybrid // ek, dk := hybrid.keygen()!'
	},
	PatternRule{
		tokens:         ['net.openssl', 'net.mbedtls', 'tls_ecdhe_rsa', 'tls_ecdhe_ecdsa']
		primitive:      'Classical TLS'
		classification: .quantum_vulnerable
		nist_reference: 'NIST IR 8547'
		recommendation: 'Audit TLS cipher/group negotiation to enable X25519MLKEM768 key share and PQC certificates.'
		v_snippet:      'import vpqc.envelope // env := envelope.seal(&recipient, data)!'
	},
	// Quantum-weakened symmetric / hash primitives (Grover / collision bounds)
	PatternRule{
		tokens:         ['aes-128', 'aes128', 'aes_128']
		primitive:      'AES-128'
		classification: .quantum_weakened
		nist_reference: 'NIST IR 8547'
		recommendation: 'Upgrade AES-128 to AES-256 for 128-bit post-quantum security margin against Grover search.'
		v_snippet:      'import vpqc.envelope // Uses AES-256-CTR + HMAC-SHA256'
	},
	PatternRule{
		tokens:         ['crypto.sha1', 'sha-1', 'sha1', 'crypto.md5', 'md5']
		primitive:      'SHA-1/MD5'
		classification: .quantum_weakened
		nist_reference: 'NIST IR 8547'
		recommendation: 'Discontinue SHA-1/MD5 immediately and migrate to SHA-256 / SHA3-256 / SHA3-512.'
		v_snippet:      'import crypto.sha3 // digest := sha3.sum256(data)'
	},
	PatternRule{
		tokens:         ['aes-256', 'aes256', 'chacha20poly1305', 'crypto.sha256', 'crypto.sha512',
			'crypto.sha3']
		primitive:      'Symmetric-256 / SHA-256 / SHA3'
		classification: .pqc_standardized
		nist_reference: 'NIST IR 8547'
		recommendation: '256-bit symmetric/hash primitives retain adequate post-quantum security margin.'
		v_snippet:      'import vpqc.slhdsa // or crypto.sha3 for SHA3-256/512'
	},
]

@[inline]
fn is_ascii_alnum(ch u8) bool {
	return (ch >= `a` && ch <= `z`) || (ch >= `0` && ch <= `9`)
}

@[inline]
fn is_ascii_alpha(ch u8) bool {
	return ch >= `a` && ch <= `z`
}

// Matches `tok` inside `lower` with boundary guards for short generic tokens like `rsa`
// so words such as `universal`, `parse_config`, `cursor`, and `rehearsal` never false-positive.
fn token_matches(lower string, tok string) bool {
	if tok != 'rsa' {
		return lower.contains(tok)
	}
	mut pos := 0
	for {
		idx := lower.index_after('rsa', pos) or { return false }
		before_ok := idx == 0 || !is_ascii_alnum(lower[idx - 1])
		after_idx := idx + 3
		after_ok := after_idx >= lower.len || !is_ascii_alpha(lower[after_idx])
		if before_ok && after_ok {
			return true
		}
		pos = idx + 1
	}
	return false
}

// classify_algorithm classifies a single algorithm or import identifier per NIST IR 8547.
pub fn classify_algorithm(name string) ?AlgorithmAssessment {
	lower := name.trim_space().to_lower()
	if lower.len == 0 {
		return none
	}
	for rule in pattern_rules {
		for tok in rule.tokens {
			if token_matches(lower, tok) {
				return AlgorithmAssessment{
					primitive:      rule.primitive
					classification: rule.classification
					nist_reference: rule.nist_reference
					recommendation: rule.recommendation
					v_snippet:      rule.v_snippet
				}
			}
		}
	}
	return none
}

// scan_source_text scans V source or configuration text line-by-line for cryptographic primitives.
pub fn scan_source_text(source_path string, content string) []Finding {
	mut findings := []Finding{}
	lines := content.split_into_lines()
	for idx, raw_line in lines {
		lower := raw_line.to_lower()
		mut matched_primitives := map[string]bool{}
		for rule in pattern_rules {
			if rule.primitive in matched_primitives {
				continue
			}
			// Avoid double-flagging standalone X25519/ML-KEM-768 on lines already classified as X25519MLKEM768.
			if rule.primitive in ['X25519/Curve25519', 'ML-KEM-768']
				&& 'X25519MLKEM768' in matched_primitives {
				continue
			}
			for tok in rule.tokens {
				if token_matches(lower, tok) {
					matched_primitives[rule.primitive] = true
					findings << Finding{
						source:         source_path
						line:           idx + 1
						primitive:      rule.primitive
						classification: rule.classification.label()
						nist_reference: rule.nist_reference
						recommendation: rule.recommendation
						v_snippet:      rule.v_snippet
					}
					break
				}
			}
		}
	}
	return findings
}

// scan_vmod audits a `v.mod` manifest for cryptographic/TLS dependencies and PQC readiness.
pub fn scan_vmod(content string) []Finding {
	mut findings := scan_source_text('v.mod', content)
	lower := content.to_lower()
	if lower.contains('openssl') || lower.contains('mbedtls') || lower.contains('tls') {
		findings << Finding{
			source:         'v.mod'
			line:           1
			primitive:      'TLS/Crypto Manifest Dependency'
			classification: Classification.quantum_vulnerable.label()
			nist_reference: 'NIST IR 8547 / NIST SP 800-227'
			recommendation: 'Verify classical TLS/crypto dependencies support hybrid X25519MLKEM768 and FIPS 203/204.'
			v_snippet:      'import vpqc.hybrid; import vpqc.mldsa; import vpqc.slhdsa'
		}
	}
	return findings
}

fn summarize(findings []Finding, files_scanned int, truncated bool) Summary {
	mut qv := 0
	mut qw := 0
	mut ps := 0
	mut hr := 0
	for f in findings {
		match f.classification {
			'quantum-vulnerable' { qv++ }
			'quantum-weakened' { qw++ }
			'pqc-standardized' { ps++ }
			'hybrid-recommended' { hr++ }
			else {}
		}
	}
	return Summary{
		total:              findings.len
		quantum_vulnerable: qv
		quantum_weakened:   qw
		pqc_standardized:   ps
		hybrid_recommended: hr
		migration_required: qv > 0 || qw > 0
		files_scanned:      files_scanned
		truncated:          truncated
	}
}

// build_report constructs an InventoryReport with computed summary counts from `findings`.
pub fn build_report(target string, findings []Finding) InventoryReport {
	return InventoryReport{
		target:   target
		findings: findings
		summary:  summarize(findings, 0, false)
	}
}

// max_scan_depth bounds recursive directory traversal in `scan_directory`.
pub const max_scan_depth = 32

// scan_directory recursively scans `.v`, `v.mod`, `.json`, `.toml`, `.yml`, `.yaml`, and `.conf`
// files under `root` up to `max_files` and `max_scan_depth` (skipping `.git`, `node_modules`,
// and symlinks), producing a NIST IR 8547 / SP 800-227 InventoryReport.
pub fn scan_directory(root string, max_files int) !InventoryReport {
	if !os.is_dir(root) {
		return error('migration: target directory does not exist: ${root}')
	}
	if max_files <= 0 {
		return error('migration: max_files must be > 0, got ${max_files}')
	}
	mut findings := []Finding{}
	mut files := []string{}
	truncated := collect_files(root, max_files, 0, mut files)
	files.sort()
	for path in files {
		rel := path.trim_string_left(root).trim_left('/')
		content := os.read_file(path) or { continue }
		if os.base(path) == 'v.mod' {
			vmod_findings := scan_vmod(content)
			for f in vmod_findings {
				findings << Finding{
					source:         rel
					line:           f.line
					primitive:      f.primitive
					classification: f.classification
					nist_reference: f.nist_reference
					recommendation: f.recommendation
					v_snippet:      f.v_snippet
				}
			}
		} else {
			findings << scan_source_text(rel, content)
		}
	}
	return InventoryReport{
		target:   root
		findings: findings
		summary:  summarize(findings, files.len, truncated)
	}
}

fn collect_files(dir string, max_files int, depth int, mut out []string) bool {
	if depth > max_scan_depth {
		return true
	}
	mut truncated := false
	mut entries := os.ls(dir) or { return false }
	entries.sort()
	for entry in entries {
		if entry == '.git' || entry == 'node_modules' {
			continue
		}
		full := os.join_path(dir, entry)
		if os.is_link(full) {
			continue
		}
		if os.is_dir(full) {
			if out.len >= max_files {
				return true
			}
			if collect_files(full, max_files, depth + 1, mut out) {
				truncated = true
			}
		} else if is_scannable_file(entry) {
			if out.len >= max_files {
				return true
			}
			out << full
		}
	}
	return truncated
}

fn is_scannable_file(name string) bool {
	if name == 'v.mod' {
		return true
	}
	ext := os.file_ext(name).to_lower()
	return ext in ['.v', '.json', '.toml', '.yml', '.yaml', '.conf']
}

struct InventoryReportDto {
	target   string
	standard string
	findings []Finding
	summary  Summary
}

// to_json serializes the InventoryReport as formatted JSON.
pub fn (r &InventoryReport) to_json() string {
	dto := InventoryReportDto{
		target:   r.target
		standard: r.standard
		findings: r.findings
		summary:  r.summary
	}
	return json2.encode(dto,
		prettify:       true
		legacy_layout:  true
		escape_unicode: true
		time_as_unix:   true
	)
}

// to_markdown renders the InventoryReport as a structured Markdown migration readiness report.
pub fn (r &InventoryReport) to_markdown() string {
	mut sb := strings.new_builder(512)
	sb.writeln('# PQC Cryptographic Inventory & Migration Report')
	sb.writeln('')
	sb.writeln('- **Target:** `${r.target}`')
	sb.writeln('- **Standards:** ${r.standard}')
	sb.writeln('- **Total Findings:** ${r.summary.total}')
	sb.writeln('- **Quantum-Vulnerable:** ${r.summary.quantum_vulnerable}')
	sb.writeln('- **Quantum-Weakened:** ${r.summary.quantum_weakened}')
	sb.writeln('- **Hybrid-Recommended:** ${r.summary.hybrid_recommended}')
	sb.writeln('- **PQC-Standardized:** ${r.summary.pqc_standardized}')
	sb.writeln('- **Files Scanned:** ${r.summary.files_scanned} (truncated: ${r.summary.truncated})')
	sb.writeln('- **Migration Required:** ${r.summary.migration_required}')
	sb.writeln('')
	if r.findings.len > 0 {
		sb.writeln('| Source | Line | Primitive | Classification | Reference | Recommendation | V Remediation |')
		sb.writeln('|---|---:|---|---|---|---|---|')
		for f in r.findings {
			sb.writeln('| `${f.source}` | ${f.line} | ${f.primitive} | `${f.classification}` | ${f.nist_reference} | ${f.recommendation} | `${f.v_snippet}` |')
		}
	} else {
		sb.writeln('No cryptographic primitives detected.')
	}
	return sb.str()
}
