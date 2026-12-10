#!/usr/bin/env python3
"""Reproducible benchmark runner for vpqc vs OpenSSL / Python cryptography baselines.

Usage:
  1. Compile `vpqc_bench.v` separately (never time `v run`):
     VJOBS=1 v -no-parallel -cc gcc -prod -no-prod-options -cflags -O3 -cflags -fno-lto -o /tmp/vpqc_bench ./vpqc/benchmarks/vpqc_bench.v
  2. Run this script:
     python3 benchmarks/run_benchmarks.py --binary /tmp/vpqc_bench
"""

from __future__ import annotations

import argparse
import ctypes
import os
import platform
import subprocess
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import x25519


def bench_openssl_kem(lib: ctypes.CDLL, alg: bytes, warmup: int, iters: int) -> tuple[float, float] | None:
    lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.EVP_PKEY_encapsulate_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_encapsulate.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.EVP_PKEY_decapsulate_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_PKEY_decapsulate.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p, ctypes.c_size_t,
    ]

    ct_buf = ctypes.create_string_buffer(2048)
    ss1 = ctypes.create_string_buffer(64)
    ss2 = ctypes.create_string_buffer(64)

    def one_op() -> None:
        kctx = lib.EVP_PKEY_CTX_new_from_name(None, alg, None)
        assert kctx and lib.EVP_PKEY_keygen_init(kctx) == 1
        pkey = ctypes.c_void_p()
        assert lib.EVP_PKEY_keygen(kctx, ctypes.byref(pkey)) == 1
        lib.EVP_PKEY_CTX_free(kctx)

        ectx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        assert ectx and lib.EVP_PKEY_encapsulate_init(ectx, None) == 1
        ct_len = ctypes.c_size_t(2048)
        ss1_len = ctypes.c_size_t(64)
        assert lib.EVP_PKEY_encapsulate(ectx, ct_buf, ctypes.byref(ct_len), ss1, ctypes.byref(ss1_len)) == 1
        lib.EVP_PKEY_CTX_free(ectx)

        dctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        assert dctx and lib.EVP_PKEY_decapsulate_init(dctx, None) == 1
        ss2_len = ctypes.c_size_t(64)
        assert lib.EVP_PKEY_decapsulate(dctx, ss2, ctypes.byref(ss2_len), ct_buf, ct_len.value) == 1
        lib.EVP_PKEY_CTX_free(dctx)
        lib.EVP_PKEY_free(pkey)

    for _ in range(warmup):
        one_op()
    t0 = time.perf_counter()
    for _ in range(iters):
        one_op()
    dt = time.perf_counter() - t0
    return (dt * 1e6 / iters, iters / dt)


def bench_python_x25519(warmup: int, iters: int) -> tuple[float, float]:
    def one_op() -> None:
        a = x25519.X25519PrivateKey.generate()
        b = x25519.X25519PrivateKey.generate()
        s1 = a.exchange(b.public_key())
        s2 = b.exchange(a.public_key())
        assert s1 == s2

    for _ in range(warmup):
        one_op()
    t0 = time.perf_counter()
    for _ in range(iters):
        one_op()
    dt = time.perf_counter() - t0
    return (dt * 1e6 / iters, iters / dt)


def read_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="Path to precompiled vpqc_bench binary")
    args = parser.parse_args()

    v_ver = subprocess.check_output(["v", "version"], text=True).strip()
    print("=== VPQC Reproducible Benchmark Report ===")
    print(f"CPU: {read_cpu_model()} ({os.cpu_count()} logical CPUs)")
    print(f"OS: {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"V Compiler: {v_ver}")
    print("Flags: -prod -no-prod-options -cflags -O3 -cflags -fno-lto (VJOBS=1, single-threaded)")
    print("")

    bench_out = subprocess.check_output([args.binary], text=True)
    print(bench_out.strip())
    print("")

    print("=== Host Reference Baselines (OpenSSL / Python cryptography) ===")
    try:
        lib = ctypes.CDLL("libcrypto.so")
        ver = lib.OpenSSL_version_num()
        print(f"OpenSSL version: {hex(ver)}")
        if ver >= 0x030500000:
            for alg in [b"ML-KEM-512", b"ML-KEM-768", b"ML-KEM-1024", b"X25519MLKEM768"]:
                us, ops = bench_openssl_kem(lib, alg, 10, 100)
                print(f"OpenSSL {alg.decode()} (keygen+encaps+decaps): {us:.1f} us/op ({ops:.1f} ops/s)")
    except OSError:
        print("OpenSSL libcrypto.so unavailable.")

    x_us, x_ops = bench_python_x25519(10, 200)
    print(f"Python cryptography X25519 (2x keygen + 2x exchange): {x_us:.1f} us/op ({x_ops:.1f} ops/s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
