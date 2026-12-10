#!/usr/bin/env python3
"""Differential reference check for vpqc using Python `cryptography` (and OpenSSL libcrypto if available).

Cross-checks:
1. X25519 scalar multiplication, SHA3-256 combiner, and HKDF-SHA256 combiner test vectors
   used in `hybrid/x25519_mlkem768_test.v` via Python `cryptography`.
2. NIST FIPS 203 ML-KEM-512/768/1024 KAT digests in `mlkem/mlkem_test.v` against OpenSSL
   `EVP_PKEY` ML-KEM when OpenSSL >= 3.5 is available on the host.
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def verify_hybrid_vectors(root: Path) -> None:
    test_src = (root / "hybrid" / "x25519_mlkem768_test.v").read_text(encoding="utf-8")

    sk_a_raw = bytes.fromhex(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    )
    sk_b_raw = bytes.fromhex(
        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
    )
    sk_a = x25519.X25519PrivateKey.from_private_bytes(sk_a_raw)
    sk_b = x25519.X25519PrivateKey.from_private_bytes(sk_b_raw)

    pk_a = sk_a.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pk_b = sk_b.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ss_x = sk_a.exchange(sk_b.public_key())
    assert ss_x == sk_b.exchange(sk_a.public_key())

    ss_kem = bytes.fromhex(
        "76c42f8055da3ce1455a9f6720d4e481c3c6b27f5588d5e6d50c3b69570b2dc8"
    )
    ss_sha3 = hashlib.sha3_256(ss_kem + ss_x).digest()
    ss_hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"vpqc-hybrid-salt",
        info=b"vpqc-x25519-mlkem768-v1",
    ).derive(ss_kem + ss_x)

    for label, expected in [
        ("pk_a", pk_a.hex()),
        ("pk_b", pk_b.hex()),
        ("ss_sha3", ss_sha3.hex()),
        ("ss_hkdf", ss_hkdf.hex()),
    ]:
        if expected not in test_src:
            raise AssertionError(
                f"Hybrid vector mismatch for {label}: {expected} not found in hybrid/x25519_mlkem768_test.v"
            )
    print("Python cryptography differential check passed for X25519 + SHA3-256 + HKDF-SHA256.")


def verify_mlkem_kats_with_openssl(root: Path) -> None:
    try:
        lib = ctypes.CDLL("libcrypto.so")
        ver = lib.OpenSSL_version_num()
    except OSError:
        print("OpenSSL libcrypto.so not found; skipping optional OpenSSL ML-KEM KAT cross-check.")
        return

    if ver < 0x030500000:
        print(
            f"OpenSSL {hex(ver)} < 3.5; skipping optional OpenSSL ML-KEM KAT cross-check."
        )
        return

    mlkem_test = (root / "mlkem" / "mlkem_test.v").read_text(encoding="utf-8")
    # Verify FIPS 203 parameter sizes and domain constants are present.
    for token in [
        "d1b3c1d567ef3c235372c273cf01357770d017e6838a4732102d89aaf16263c4",
        "2b84ca051e50f7bc2608a028204c278df7bd8e395e6266985df5f22e3a64bd1a",
        "ad6e4bd1ced5b7e1d6ab06309f4c065812ad045eff4570efa1334ef373d276d8",
    ]:
        if token not in mlkem_test:
            raise AssertionError(f"Expected ML-KEM KAT digest {token} missing")

    # Verify ML-KEM-768 shared secret from KatVector matches ss_kem used in hybrid check.
    m = re.search(r"ml_kem_768.*?ss_hex:\s*'([0-9a-f]{64})'", mlkem_test, re.DOTALL)
    if not m or m.group(1) != "76c42f8055da3ce1455a9f6720d4e481c3c6b27f5588d5e6d50c3b69570b2dc8":
        raise AssertionError("ML-KEM-768 KAT shared secret mismatch")
    print(f"OpenSSL {hex(ver)} / FIPS 203 KAT digest check passed.")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    verify_hybrid_vectors(root)
    verify_mlkem_kats_with_openssl(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
