# VPQC — V Post-Quantum Cryptography

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`vpqc` is the Pure-V Post-Quantum Cryptography module for the **Vlang Science** ecosystem
(`vlang-science/vpqc`).
It provides standardized NIST PQC primitives, IETF hybrid key exchange, memory-wipe primitives,
and NIST IR 8547 / SP 800-227 migration auditing with **strict cryptographic isolation**
(`dependencies: []` — zero `vsl`, `vtl`, or `vql` imports).

## Packages

| Package | Standard | Implementation | Default Pure-V |
|---|---|---|---|
| `vpqc.subtle` | Constant-time & zeroization | Wraps `crypto.subtle` + volatile C memory-barrier `zeroize` | Yes |
| `vpqc.mlkem` | **FIPS 203** (`ML-KEM-512`, `768`, `1024`) | Pure V NTT over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$, implicit rejection, `ek` modulus checks | Yes |
| `vpqc.mldsa` | **FIPS 204** (`ML-DSA-44`, `65`, `87`) | Pure V audited wrapper over V stdlib `x.crypto.mldsa` (context <= 255 B, zeroize) | Yes |
| `vpqc.slhdsa` | **FIPS 205** (`SLH-DSA-*` 12 variants) | Optional **OpenSSL 3.5+ FFI** (`-d vpqc_slhdsa_openssl`), NOT Pure V | Stub (`is_available() == false`, zero `-lcrypto`) |
| `vpqc.hybrid` | IETF `draft-ietf-tls-ecdhe-mlkem` (`X25519MLKEM768`) | `x.crypto.curve25519` + `vpqc.mlkem` + `SHA3-256` / labeled `HKDF-SHA256` | Yes |
| `vpqc.migration` | **NIST IR 8547 / SP 800-227** | Source & `v.mod` crypto inventory scanner + JSON/Markdown migration reports | Yes |

## Strict Isolation Contract

- `v.mod` declares `dependencies: []`.
- `vpqc` **never** imports `vsl`, `vtl`, or `vql`.
- `x.crypto.slhdsa` is imported **only** in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`. Default
  builds do not link `-lcrypto`.
- Production `keygen`, `encaps`, `sign` draw randomness exclusively from `crypto.rand.bytes`.
  Deterministic `*_derand` / `from_seed` APIs are explicitly documented for NIST KATs and
  reproducible tests only.

## Verification

Run scoped single-package tests from `~/.vmodules`:

```bash
python3 vpqc/tools/check_isolation.py --root vpqc
python3 vpqc/tools/audit_public_docs.py --root vpqc --summary
v -no-parallel -cc gcc test ./vpqc/subtle
v -no-parallel -cc gcc test ./vpqc/mlkem
v -no-parallel -cc gcc test ./vpqc/mldsa
v -no-parallel -cc gcc test ./vpqc/slhdsa
v -no-parallel -cc gcc test ./vpqc/hybrid
v -no-parallel -cc gcc test ./vpqc/migration
```

Optional OpenSSL 3.5+ SLH-DSA verification (only on hosts with OpenSSL >= 3.5):

```bash
v -no-parallel -cc gcc -d vpqc_slhdsa_openssl test ./vpqc/slhdsa
```

## Documentation & Governance

- [Architecture & Module Boundaries](docs/ARCHITECTURE.md)
- [ADRs](docs/adr/README.md)
- [Security & CVE Disclosure Policy](SECURITY.md)
- [Maintainers & Maintenance Model](MAINTAINERS.md)
- [Roadmap](ROADMAP.md)
- [Agent & Contributor Guide](AGENTS.md)
