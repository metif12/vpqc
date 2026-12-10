#!/usr/bin/env python3
"""Differential reference check for vpqc using Python `cryptography` and OpenSSL libcrypto.

Cross-checks:
1. X25519 scalar multiplication, SHA3-256 combiner, and HKDF-SHA256 combiner test vectors
   used in `hybrid/x25519_mlkem768_test.v` via Python `cryptography`.
2. NIST FIPS 203 ML-KEM-512/768/1024 KAT vectors in `mlkem/mlkem_test.v` directly against
   OpenSSL `EVP_PKEY` ML-KEM via `ctypes` when OpenSSL >= 3.5 is available on the host.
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


def _openssl_mlkem_kat(
    lib: ctypes.CDLL, alg: bytes, seed: bytes, ikme: bytes
) -> tuple[bytes, bytes, bytes, bytes]:
    lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_BLD_new.restype = ctypes.c_void_p
    lib.OSSL_PARAM_BLD_free.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_BLD_push_octet_string.restype = ctypes.c_int
    lib.OSSL_PARAM_BLD_push_octet_string.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t
    ]
    lib.OSSL_PARAM_BLD_to_param.restype = ctypes.c_void_p
    lib.OSSL_PARAM_BLD_to_param.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_CTX_set_params.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_keygen.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.EVP_PKEY_get_octet_string_param.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.EVP_PKEY_encapsulate_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_encapsulate.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)
    ]

    kctx = lib.EVP_PKEY_CTX_new_from_name(None, alg, None)
    assert kctx
    bld = lib.OSSL_PARAM_BLD_new()
    seed_buf = ctypes.create_string_buffer(seed, len(seed))
    assert lib.OSSL_PARAM_BLD_push_octet_string(bld, b"seed", seed_buf, len(seed)) == 1
    params = lib.OSSL_PARAM_BLD_to_param(bld)
    assert lib.EVP_PKEY_keygen_init(kctx) > 0
    assert lib.EVP_PKEY_CTX_set_params(kctx, params) > 0
    pkey = ctypes.c_void_p()
    assert lib.EVP_PKEY_keygen(kctx, ctypes.byref(pkey)) > 0
    lib.OSSL_PARAM_free(params)
    lib.OSSL_PARAM_BLD_free(bld)
    lib.EVP_PKEY_CTX_free(kctx)

    ek_buf = ctypes.create_string_buffer(2048)
    ek_len = ctypes.c_size_t(2048)
    dk_buf = ctypes.create_string_buffer(4096)
    dk_len = ctypes.c_size_t(4096)
    assert lib.EVP_PKEY_get_octet_string_param(pkey, b"pub", ek_buf, 2048, ctypes.byref(ek_len)) == 1
    assert lib.EVP_PKEY_get_octet_string_param(pkey, b"priv", dk_buf, 4096, ctypes.byref(dk_len)) == 1

    ectx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    ebld = lib.OSSL_PARAM_BLD_new()
    ikme_buf = ctypes.create_string_buffer(ikme, len(ikme))
    assert lib.OSSL_PARAM_BLD_push_octet_string(ebld, b"ikme", ikme_buf, len(ikme)) == 1
    eparams = lib.OSSL_PARAM_BLD_to_param(ebld)
    assert lib.EVP_PKEY_encapsulate_init(ectx, eparams) > 0
    ct_buf = ctypes.create_string_buffer(2048)
    ct_len = ctypes.c_size_t(2048)
    ss_buf = ctypes.create_string_buffer(64)
    ss_len = ctypes.c_size_t(64)
    assert lib.EVP_PKEY_encapsulate(ectx, ct_buf, ctypes.byref(ct_len), ss_buf, ctypes.byref(ss_len)) == 1

    lib.OSSL_PARAM_free(eparams)
    lib.OSSL_PARAM_BLD_free(ebld)
    lib.EVP_PKEY_CTX_free(ectx)
    lib.EVP_PKEY_free(pkey)

    return (
        ek_buf.raw[: ek_len.value],
        dk_buf.raw[: dk_len.value],
        ct_buf.raw[: ct_len.value],
        ss_buf.raw[: ss_len.value],
    )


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
    specs = [
        (b"ML-KEM-512", "ml_kem_512"),
        (b"ML-KEM-768", "ml_kem_768"),
        (b"ML-KEM-1024", "ml_kem_1024"),
    ]
    for alg_bytes, kind_tok in specs:
        pat = (
            rf"kind:\s*\.{kind_tok}\s*"
            r"d_hex:\s*'([0-9a-f]+)'\s*"
            r"z_hex:\s*'([0-9a-f]+)'\s*"
            r"m_hex:\s*'([0-9a-f]+)'\s*"
            r"ek_len:\s*\S+\s*dk_len:\s*\S+\s*ct_len:\s*\S+\s*"
            r"ek_sha256:\s*'([0-9a-f]{64})'\s*"
            r"dk_sha256:\s*'([0-9a-f]{64})'\s*"
            r"ct_sha256:\s*'([0-9a-f]{64})'\s*"
            r"ss_hex:\s*'([0-9a-f]{64})'"
        )
        m = re.search(pat, mlkem_test)
        if not m:
            raise AssertionError(f"Could not parse KAT vector for {kind_tok} in mlkem_test.v")
        d_hex, z_hex, m_hex, ek_sha, dk_sha, ct_sha, ss_hex = m.groups()
        ek, dk, ct, ss = _openssl_mlkem_kat(
            lib, alg_bytes, bytes.fromhex(d_hex + z_hex), bytes.fromhex(m_hex)
        )
        assert hashlib.sha256(ek).hexdigest() == ek_sha, f"{kind_tok} ek_sha256 mismatch"
        assert hashlib.sha256(dk).hexdigest() == dk_sha, f"{kind_tok} dk_sha256 mismatch"
        assert hashlib.sha256(ct).hexdigest() == ct_sha, f"{kind_tok} ct_sha256 mismatch"
        assert ss.hex() == ss_hex, f"{kind_tok} ss mismatch"

    print(f"OpenSSL {hex(ver)} live EVP_PKEY ML-KEM-512/768/1024 KAT cross-check passed.")


def verify_slhdsa_kats_with_openssl(root: Path) -> None:
    try:
        lib = ctypes.CDLL("libcrypto.so")
        ver = lib.OpenSSL_version_num()
    except OSError:
        print("OpenSSL libcrypto.so not found; skipping optional OpenSSL SLH-DSA KAT cross-check.")
        return

    if ver < 0x030500000:
        print(f"OpenSSL {hex(ver)} < 3.5; skipping optional OpenSSL SLH-DSA KAT cross-check.")
        return

    slh_test = (root / "slhdsa" / "slhdsa_test.v").read_text(encoding="utf-8")
    lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_BLD_new.restype = ctypes.c_void_p
    lib.OSSL_PARAM_BLD_free.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_BLD_push_octet_string.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t
    ]
    lib.OSSL_PARAM_BLD_push_int.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    lib.OSSL_PARAM_BLD_to_param.restype = ctypes.c_void_p
    lib.OSSL_PARAM_BLD_to_param.argtypes = [ctypes.c_void_p]
    lib.OSSL_PARAM_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_CTX_set_params.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_keygen.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.EVP_PKEY_get_octet_string_param.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.EVP_SIGNATURE_fetch.restype = ctypes.c_void_p
    lib.EVP_SIGNATURE_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_SIGNATURE_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_sign_message_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_sign.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p, ctypes.c_size_t
    ]

    seed = bytes(range(1, 49))
    msg = b"vpqc pure-v slh-dsa kat"
    ctx_str = b"vpqc-fips205"

    for alg in [b"SLH-DSA-SHAKE-128f", b"SLH-DSA-SHAKE-128s"]:
        kctx = lib.EVP_PKEY_CTX_new_from_name(None, alg, None)
        assert kctx
        bld = lib.OSSL_PARAM_BLD_new()
        sbuf = ctypes.create_string_buffer(seed, len(seed))
        assert lib.OSSL_PARAM_BLD_push_octet_string(bld, b"seed", sbuf, len(seed)) == 1
        params = lib.OSSL_PARAM_BLD_to_param(bld)
        assert lib.EVP_PKEY_keygen_init(kctx) == 1
        assert lib.EVP_PKEY_CTX_set_params(kctx, params) == 1
        pkey = ctypes.c_void_p()
        assert lib.EVP_PKEY_keygen(kctx, ctypes.byref(pkey)) == 1
        lib.OSSL_PARAM_free(params)
        lib.OSSL_PARAM_BLD_free(bld)
        lib.EVP_PKEY_CTX_free(kctx)

        pk_buf = ctypes.create_string_buffer(64)
        pk_len = ctypes.c_size_t(64)
        assert lib.EVP_PKEY_get_octet_string_param(pkey, b"pub", pk_buf, 64, ctypes.byref(pk_len)) == 1

        sctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        sig_alg = lib.EVP_SIGNATURE_fetch(None, alg, None)
        sbld = lib.OSSL_PARAM_BLD_new()
        cbuf = ctypes.create_string_buffer(ctx_str, len(ctx_str))
        assert lib.OSSL_PARAM_BLD_push_octet_string(sbld, b"context-string", cbuf, len(ctx_str)) == 1
        assert lib.OSSL_PARAM_BLD_push_int(sbld, b"deterministic", 1) == 1
        sparams = lib.OSSL_PARAM_BLD_to_param(sbld)
        assert lib.EVP_PKEY_sign_message_init(sctx, sig_alg, sparams) == 1
        mbuf = ctypes.create_string_buffer(msg, len(msg))
        sig_buf = ctypes.create_string_buffer(20000)
        sig_len = ctypes.c_size_t(20000)
        assert lib.EVP_PKEY_sign(sctx, sig_buf, ctypes.byref(sig_len), mbuf, len(msg)) == 1

        pk_hex = pk_buf.raw[: pk_len.value].hex()
        sig_sha = hashlib.sha256(sig_buf.raw[: sig_len.value]).hexdigest()
        assert pk_hex in slh_test, f"{alg.decode()} pk mismatch"
        assert sig_sha in slh_test, f"{alg.decode()} sig_sha256 mismatch"

        lib.OSSL_PARAM_free(sparams)
        lib.OSSL_PARAM_BLD_free(sbld)
        lib.EVP_SIGNATURE_free(sig_alg)
        lib.EVP_PKEY_CTX_free(sctx)
        lib.EVP_PKEY_free(pkey)

    print(f"OpenSSL {hex(ver)} live EVP_PKEY SLH-DSA-SHAKE-128f/128s KAT cross-check passed.")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    verify_hybrid_vectors(root)
    verify_mlkem_kats_with_openssl(root)
    verify_slhdsa_kats_with_openssl(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
