# VPQC Examples

Self-contained Pure-V examples demonstrating `vpqc` `v0.2.0`:

| Example | Description |
|---|---|
| `mlkem_key_exchange/` | FIPS 203 ML-KEM-768 encapsulation, decapsulation, and `zeroize` |
| `hybrid_x25519_mlkem768/` | IETF `X25519MLKEM768` hybrid KEM with `HKDF-SHA256` combiner |
| `mldsa_signed_document/` | FIPS 204 ML-DSA-65 signing with `vpqc.codec` PEM key round-trip |
| `slhdsa_pure_v_signature/` | Pure-V FIPS 205 `SLH-DSA-SHAKE-128f` with zero `-lcrypto` linkage |
| `pqc_authenticated_envelope/` | KEM-DEM authenticated envelope + ML-DSA-65 sender binding |
| `nist_ir8547_migration_audit/` | Recursive NIST IR 8547 / SP 800-227 inventory & Markdown report |

Run any example from `~/.vmodules`:

```bash
v -no-parallel -cc gcc run ./vpqc/examples/mlkem_key_exchange
```
