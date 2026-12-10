# VPQC Roadmap

## `v0.1.0` — Foundation & NIST PQC Standards (Current)

- [x] **Cryptographic Isolation (`ADR-001`, `ADR-004`):** `dependencies: []` enforced via
      `tools/check_isolation.py` and CI.
- [x] **`vpqc.subtle`:** Constant-time primitives + C volatile/barrier `zeroize` preventing
      dead-store elimination.
- [x] **`vpqc.mlkem`:** Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) with implicit rejection,
      `ek` modulus validation, and OpenSSL 4.1.1 cross-checked KAT vectors.
- [x] **`vpqc.mldsa`:** Pure-V FIPS 204 (`ML-DSA-44`, `65`, `87`) audited wrapper over
      `x.crypto.mldsa` with context/key validation and FIPS 204 KATs.
- [x] **`vpqc.slhdsa`:** Capability-gated FIPS 205 OpenSSL 3.5+ FFI provider (`-d
      vpqc_slhdsa_openssl`), zero `-lcrypto` linkage in default Pure-V builds.
- [x] **`vpqc.hybrid`:** IETF `X25519MLKEM768` hybrid KEM with `SHA3-256` and labeled
      `HKDF-SHA256` combiners, differentially checked against Python `cryptography` and
      OpenSSL.
- [x] **`vpqc.migration`:** NIST IR 8547 / SP 800-227 source & `v.mod` inventory auditor
      emitting JSON and Markdown reports.

## `v0.2.0` — Extended Standards & Interoperability

- [ ] Pure-V optional fallback for `vpqc.slhdsa` (`SLH-DSA-SHA2-128s` / `SHAKE-128s`) when
      OpenSSL 3.5+ is unavailable.
- [ ] PEM/DER SubjectPublicKeyInfo (SPKI) and PKCS#8 key encoding helpers for ML-KEM and ML-DSA
      (IETF LAMPS OIDs).
- [ ] `SecP256r1MLKEM768` hybrid KEM profile alongside `X25519MLKEM768`.
- [ ] Full NIST ACVP JSON vector ingestion runner in CI (`tools/acvp_runner.py`).
- [ ] Formal constant-time / `valgrind` / `ctgrind` taint check job in CI.
