# ADR-004: VPQC Cryptographic Isolation, Pure-V Primitives & Capability-Gated SLH-DSA

- **Status:** Accepted
- **Date:** 2026-12-10
- **Scope:** `vlang-science/vpqc`

## Context

V `0.5.3` stdlib provides `crypto.rand`, `crypto.sha3`, `crypto.hkdf`, `crypto.subtle`,
`x.crypto.curve25519`, `x.crypto.mldsa` (Pure-V FIPS 204), and `x.crypto.slhdsa` (OpenSSL 3.5+
C FFI emitting `#flag -lcrypto` and an `init()` panic when OpenSSL < 3.5). V stdlib lacks FIPS
203 (ML-KEM), hybrid `X25519MLKEM768`, explicit volatile `zeroize`, and PQC migration auditing.

## Decision

1. **Pure-V ML-KEM (`vpqc.mlkem`):** Implement FIPS 203 (`ML-KEM-512`, `768`, `1024`) in Pure V
   over `crypto.sha3` and `crypto.subtle` with exact $\mathbb{Z}_{3329}$ NTT, Section 7.2
   encapsulation-key modulus validation, Section 7.3 decapsulation-key checks, and
   constant-time implicit rejection.
2. **Audited ML-DSA (`vpqc.mldsa`):** Wrap V stdlib `x.crypto.mldsa` with strict context (`<=
   255`) and key/signature byte-length validation plus explicit `zeroize` state tracking.
3. **Volatile Zeroization (`vpqc.subtle`):** Provide `zeroize` backed by volatile writes and a
   compiler memory barrier (`subtle/wipe.h`) to prevent dead-store elimination.
4. **Capability-Gated SLH-DSA (`vpqc.slhdsa`):** Isolate `import x.crypto.slhdsa` solely inside
   `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` behind `-d vpqc_slhdsa_openssl`. Default Pure-V
   builds use `slhdsa_notd_vpqc_slhdsa_openssl.v` with zero `-lcrypto` linkage and
   `is_available() == false`.
5. **Hybrid KEM & Migration (`vpqc.hybrid`, `vpqc.migration`):** Implement `X25519MLKEM768` per
   IETF `draft-ietf-tls-ecdhe-mlkem` and a NIST IR 8547 / SP 800-227 inventory scanner.

## Consequences

- Default `vpqc` builds are Pure V (plus tiny C inline `volatile` wipe header) with zero
  external OpenSSL requirement.
- Users needing FIPS 205 SLH-DSA can opt into `-d vpqc_slhdsa_openssl` explicitly while
  remaining honestly informed it uses OpenSSL FFI.
