# AGENTS.md — Maintainer & AI Agent Guide for `vlang-science/vpqc`

This file defines the operational and security rules for human maintainers and AI coding agents
working on `vlang-science/vpqc`. Read it alongside
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`SECURITY.md`](SECURITY.md),
[`MAINTAINERS.md`](MAINTAINERS.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 1. Strict Cryptographic Isolation Boundary

`vpqc` (`v.mod`: `name: 'vpqc'`, `version: '0.1.0'`, `dependencies: []`) is the **isolated
cryptographic boundary** of the Vlang Science ecosystem (`ADR-001`, `ADR-004`).

- **NEVER** add `vsl`, `vtl`, `vql`, or external VPM dependencies to `v.mod`.
- **NEVER** import `vsl.*`, `vtl.*`, or `vql.*` anywhere in `vpqc`.
- **ONLY** `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` may `import x.crypto.slhdsa`. Default Pure-V
  builds without `-d vpqc_slhdsa_openssl` MUST compile with zero `-lcrypto` linkage.
- Run `python3 tools/check_isolation.py` before every commit or PR.

---

## 2. Canonical Directory Map

| Path | Responsibility | Notes |
|---|---|---|
| `subtle/` | Volatile zeroization (`wipe.h`, `wipe.v`) + `crypto.subtle` wrappers | Prevents dead-store elimination on secret buffers |
| `mlkem/` | Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) | Constant-time implicit rejection + `ek` modulus check |
| `mldsa/` | Pure-V FIPS 204 wrapper over `x.crypto.mldsa` (`ML-DSA-44`, `65`, `87`) | Enforces `context.len <= 255`, length checks, `zeroize` |
| `slhdsa/` | FIPS 205 capability-gated OpenSSL 3.5+ FFI provider | Paired `_d_` / `_notd_` files; NOT Pure V |
| `hybrid/` | IETF `X25519MLKEM768` hybrid KEM (`SHA3-256` & `HKDF-SHA256`) | Built on `x.crypto.curve25519` + `vpqc.mlkem` |
| `migration/` | NIST IR 8547 / SP 800-227 inventory scanner & JSON/MD reporter | Scans V sources and `v.mod` manifests |
| `tools/` | `audit_public_docs.py`, `check_isolation.py`, `verify_cryptography.py` | Enforced in CI |
| `bin/` | Scoped single-package test runner (`bin/test`) | Sequential single-package `v test` invocations |
| `docs/` | `ARCHITECTURE.md` and `docs/adr/` (`ADR-001`, `ADR-004`, `ADR-005`) | |
| `.github/` | CI workflows (`ci.yml`, `v-lint.yml`, `danger.yml`) & Danger checks | Linked-issue PR policy |

Sync rule: whenever a new top-level directory is approved, update this table,
`docs/ARCHITECTURE.md`, and `knownTopLevelDirs` in `.github/danger/danger-core.mjs` together.

---

## 3. Cryptographic Hygiene Rules

1. **Randomness:** Production `keygen`, `encaps`, and `sign` functions MUST draw entropy
   exclusively from `crypto.rand.bytes`.
2. **Deterministic APIs:** Deterministic variants MUST be named `*_derand` or `from_seed` with
   doc warnings restricting them to NIST KATs and reproducible tests.
3. **Constant-Time & Implicit Rejection:** Never branch on secret values, private keys, or
   decrypted plaintexts. `mlkem.decaps` MUST always return a shared secret via constant-time
   comparison + `subtle.constant_time_copy`.
4. **Zeroization:** Wipe sensitive temporary keys, seeds, and shared secrets with
   `vpqc.subtle.zeroize` before returning. Never log or embed secret material in errors or
   panics.
5. **Public Documentation:** Every `pub` declaration in non-test `.v` files MUST have an
   immediate `//` doc comment (`missing_public_docs=0`).

---

## 4. Local Workstation Safety

Execute local V commands from `/home/ulisesjcf/.vmodules`, one process at a time (`pgrep -a -x
v`), wrapped in `flock` and `systemd-run --user --scope` with `MemoryHigh=1G`,
`MemoryMax=1536M`, `MemorySwapMax=0`, `CPUQuota=150%`, `TasksMax=64`, `VJOBS=1`, `v
-no-parallel -cc gcc`, running **one package per `v test` invocation**.
