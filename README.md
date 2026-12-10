# VPQC — V Post-Quantum Cryptography

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`vpqc` (`v0.2.0`) is the Pure-V Post-Quantum Cryptography module for the **Vlang Science**
ecosystem (`vlang-science/vpqc`). It delivers standardized NIST PQC primitives, hybrid KEM and
composite signatures, authenticated KEM-DEM envelopes, bounded PEM/OID codecs, runnable
examples, reproducible benchmarks, and NIST IR 8547 / SP 800-227 migration auditing with **strict
cryptographic isolation** (`dependencies: []` — zero `vsl`, `vtl`, or `vql` imports).

## Packages

| Package | Standard | Implementation | Default Pure-V |
|---|---|---|---|
| `vpqc.subtle` | Constant-time & zeroization | Wraps `crypto.subtle` + volatile C memory-barrier `zeroize` | Yes |
| `vpqc.mlkem` | **FIPS 203** (`ML-KEM-512`, `768`, `1024`) | Pure V NTT over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$, implicit rejection, `ek` modulus checks | Yes |
| `vpqc.mldsa` | **FIPS 204** (`ML-DSA-44`, `65`, `87`) | Pure V audited wrapper over `x.crypto.mldsa` (context <= 255 B, zeroize) | Yes |
| `vpqc.slhdsa` | **FIPS 205** (`SLH-DSA-SHAKE-128f/128s` + 10 OpenSSL variants) | Pure-V `SHAKE-128f/128s` + optional OpenSSL 3.5+ FFI (`-d vpqc_slhdsa_openssl`) | Yes (`SHAKE-128f/128s`), zero `-lcrypto` |
| `vpqc.hybrid` | `X25519MLKEM768` & `Ed25519+ML-DSA-65` | `x.crypto.curve25519` + `vpqc.mlkem` + `crypto.ed25519` + `vpqc.mldsa` | Yes |
| `vpqc.envelope` | Authenticated PQC KEM-DEM | `ML-KEM-768`/`X25519MLKEM768` + `HKDF-SHA256` + `AES-256-CTR` + `HMAC-SHA256` + `ML-DSA-65` | Yes |
| `vpqc.codec` | Bounded PEM armor & NIST OIDs | NIST PQC CSOR OIDs + strict size-capped PEM encode/decode | Yes |
| `vpqc.migration` | **NIST IR 8547 / SP 800-227** | Bounded recursive source/`v.mod` scanner + V remediation snippets + JSON/MD reports | Yes |

## Strict Isolation Contract

- `v.mod` declares `dependencies: []`.
- `vpqc` **never** imports `vsl`, `vtl`, or `vql`.
- `x.crypto.slhdsa` is imported **only** in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`. Default
  builds do not link `-lcrypto` while still providing Pure-V `SLH-DSA-SHAKE-128f` and
  `SLH-DSA-SHAKE-128s`.
- Production `keygen`, `encaps`, `sign`, and `seal` draw randomness exclusively from
  `crypto.rand.bytes`. Deterministic `*_derand` / `from_seed` APIs are explicitly documented for
  NIST KATs and reproducible tests only.

## Verification

Run scoped single-package tests and examples from `~/.vmodules`:

```bash
python3 vpqc/tools/check_isolation.py --root vpqc
python3 vpqc/tools/audit_public_docs.py --root vpqc --summary
./vpqc/bin/test
```

Optional OpenSSL 3.5+ SLH-DSA verification (only on hosts with OpenSSL >= 3.5):

```bash
v -no-parallel -cc gcc -d vpqc_slhdsa_openssl test ./vpqc/slhdsa
```

## Documentation & Governance

- [Architecture & Module Boundaries](docs/ARCHITECTURE.md)
- [Examples](examples/README.md) & [Benchmarks](benchmarks/README.md)
- [ADRs](docs/adr/README.md)
- [Security & CVE Disclosure Policy](SECURITY.md)
- [Maintainers & Maintenance Model](MAINTAINERS.md)
- [Roadmap](ROADMAP.md)
- [Agent & Contributor Guide](AGENTS.md)

## Community Acknowledgements & Prior Art

`vpqc` is an independent `vlang-science` module (`MIT`) with zero external VPM dependencies,
and respectfully acknowledges prior V and open-source cryptography work:

- [`bstnbuck/V-crypto`](https://github.com/bstnbuck/V-crypto) (`MIT`) for pioneering classic
  symmetric ciphers, block modes, and hash primitives in V (external community repository,
  separately maintained and licensed).
- Upstream V standard library contributors to `x.crypto.mldsa` (ported from Go's
  `crypto/internal/fips140/mldsa`, `BSD-3-Clause`), `x.crypto.slhdsa` (`MIT`), and
  `x.crypto.curve25519` (`MIT`).
- Public NIST post-quantum specifications (**FIPS 203**, **FIPS 204**, **FIPS 205**, **NIST IR
  8547**, **NIST SP 800-227**) and IETF `draft-ietf-tls-ecdhe-mlkem`.
