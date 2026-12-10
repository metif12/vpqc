# Maintainers & Maintenance Model

## Repository Ownership & Maintainers

- **Organization:** [vlang-science](https://github.com/vlang-science)
- **Primary Maintainer:** `@ulises-jeremias` (Architecture, Cryptography & Release Lead)

## Triage & Review SLAs

| Item Type | Target Initial Response | Target Resolution / Decision |
|---|---|---|
| Private Security Advisory (`SECURITY.md`) | Within 48 hours | Coordinated patch & CVE disclosure per severity |
| Cryptographic Correctness / Side-Channel Bug | Within 72 hours | Blocking fix prior to next patch tag |
| Pull Request (linked issue + passing CI/Danger) | Within 5 business days | Independent review + merge on green checks |
| Feature / Standard Proposal Issue | Within 7 business days | Scoped against `ROADMAP.md` & `ADR-004` |

## Release Cadence

- `vpqc` uses **independent SemVer tags** (`v0.1.0`, `v0.1.1`, `v0.2.0`, ...) with **zero
  lockstep coupling** to `vsl`, `vtl`, or `vql`.
- Security patches on `main` are released immediately as patch tags (`v0.x.y`) accompanied by a
  GitHub Security Advisory when applicable.

## CI Runner & Cost Expectations

- All required checks run on standard GitHub-hosted `ubuntu-24.04` runners (`VJOBS=1`, scoped
  single-package `./bin/test`) with zero GPU or self-hosted runner requirements.
- Default Pure-V CI requires only the pinned V compiler
  (`60dc7622e6bc12996707172281b0e2dc8ee8445a`), Python 3, and Node 22.
- Optional OpenSSL 3.5+ SLH-DSA verification runs as a clearly labeled capability-gated test
  (`-d vpqc_slhdsa_openssl`) only on environments providing OpenSSL >= 3.5.
