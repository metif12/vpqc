# VPQC Architecture

## 1. Ecosystem Dependency Boundary (`ADR-001` / `ADR-004`)

`vpqc` sits in an isolated trust boundary that depends **only** on V's standard library
(`crypto.rand`, `crypto.sha3`, `crypto.sha256`, `crypto.hkdf`, `crypto.subtle`,
`x.crypto.mldsa`, `x.crypto.curve25519`, and conditionally `x.crypto.slhdsa`):

```text
          V Stdlib (crypto.*, x.crypto.*)
                        |
                        v
               vlang-science/vpqc
               (dependencies: [])
      [ZERO imports of vsl, vtl, or vql]
```

## 2. Package Architecture

| Package | Responsibility | Key Security Invariants |
|---|---|---|
| `subtle` | Constant-time comparisons/copies and volatile `zeroize` | Compiler memory barrier prevents dead-store elimination |
| `mlkem` | Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) | Exact NTT over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$; `ek` modulus check `< 3329`; constant-time implicit rejection |
| `mldsa` | Pure-V FIPS 204 wrapper over `x.crypto.mldsa` | Context `<= 255` bytes; explicit key/sig size checks; key `zeroize` state |
| `slhdsa` | Optional FIPS 205 OpenSSL 3.5+ FFI provider | `import x.crypto.slhdsa` isolated to `slhdsa_d_vpqc_slhdsa_openssl.v`; zero `-lcrypto` in default Pure-V build |
| `hybrid` | IETF `X25519MLKEM768` hybrid KEM | `1216 B` `ek`, `1120 B` `ct`, `32 B` `ss`; rejects zero/low-order X25519 points; `SHA3-256` & labeled `HKDF-SHA256` combiners |
| `migration` | NIST IR 8547 / SP 800-227 inventory auditor | Classifies primitives and emits structured JSON & Markdown reports |

## 3. Randomness & Determinism Separation

- Production functions (`keygen`, `encaps`, `sign`, `generate`) obtain entropy exclusively via
  `crypto.rand.bytes`.
- Deterministic functions (`keygen_derand`, `encaps_derand`, `from_seed`, `sign_mu`) are
  explicitly named and documented for NIST ACVP/KAT testing and reproducible test suites only.

## 4. Conditional FFI Isolation (`vpqc.slhdsa`)

V stdlib's `x.crypto.slhdsa` unconditionally emits `#flag -lcrypto` and panics at `init()` if
linked against OpenSSL < 3.5. To keep Pure-V builds portable and dependency-free:

- `slhdsa/slhdsa_notd_vpqc_slhdsa_openssl.v` (default): compiles with zero C/OpenSSL headers or
  linkage, returning `is_available() == false` and an explicit `!` error on cryptographic
  calls.
- `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` (`-d vpqc_slhdsa_openssl`): wraps `x.crypto.slhdsa`
  for hosts with OpenSSL >= 3.5.
- `tools/check_isolation.py` enforces this boundary in CI.
