"""Classical microbenchmarks for Sealed (PQC-M01-06).

Records environment metadata and timings. Educational ElGamal/Rabin benches
use the same bit sizes as protocol defaults so results are comparable to what
the educational generators actually create — not inflated 1024-bit demos.
"""
import json
import os
import platform
import statistics
import sys
import time
import timeit
from datetime import datetime, timezone

from Crypto.Random import get_random_bytes

import aes_utils
import elgamal_utils
import protocol
import rsa_utils
import rabin_utils
from aes_utils import AES_KEY_LEN


def _env():
    info = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "commit": os.popen("git rev-parse HEAD 2>/dev/null").read().strip() or "unknown",
        "pycryptodome": __import__("importlib.metadata", fromlist=["version"]).version("pycryptodome"),
    }
    try:
        info["cryptography_installed"] = __import__(
            "importlib.metadata", fromlist=["version"]
        ).version("cryptography")
    except Exception:
        info["cryptography_installed"] = None
    return info


def _time_ms(fn, number, repeat=5):
    timer = timeit.Timer(fn)
    # Warm-up
    timer.timeit(number=max(1, number // 10 or 1))
    samples = [t * 1000.0 / number for t in timer.repeat(repeat=repeat, number=number)]
    return {
        "iterations": number,
        "repeat": repeat,
        "mean_ms": statistics.mean(samples),
        "stdev_ms": statistics.pstdev(samples) if len(samples) > 1 else 0.0,
        "min_ms": min(samples),
        "max_ms": max(samples),
        "p50_ms": statistics.median(samples),
    }


def main():
    env = _env()
    print("Sealed classical baseline", json.dumps(env, indent=2))
    print("Generating keys...")
    t0 = time.perf_counter()
    rsa_priv, rsa_pub = rsa_utils.generate_rsa_keys(protocol.DEFAULT_RSA_BITS)
    rsa_keygen_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    el_pub, el_priv = elgamal_utils.generate_elgamal_keys(protocol.DEFAULT_ELGAMAL_BITS)
    el_keygen_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    r_n, r_p, r_q = rabin_utils.generate_rabin_keys(protocol.DEFAULT_RABIN_BITS)
    rab_keygen_s = time.perf_counter() - t0

    aes_key = get_random_bytes(AES_KEY_LEN)
    plaintext = b"x" * 1024

    results = {
        "env": env,
        "keygen_seconds": {
            f"rsa_{protocol.DEFAULT_RSA_BITS}": rsa_keygen_s,
            f"elgamal_{protocol.DEFAULT_ELGAMAL_BITS}": el_keygen_s,
            f"rabin_primes_{protocol.DEFAULT_RABIN_BITS}": rab_keygen_s,
        },
        "ops": {},
        "notes": [
            "ElGamal/Rabin are educational-only on networked paths after PQC-M01-03.",
            "Operational GUI path is RSA wrap + AES-256-GCM + RSA PKCS#1 v1.5 sign.",
            "RSA-OAEP uses SHA-256 after PQC-M01-04.",
        ],
    }

    def bench_rsa():
        enc = rsa_utils.rsa_encrypt(aes_key, rsa_pub)
        rsa_utils.rsa_decrypt(enc, rsa_priv)

    def bench_elgamal():
        enc = elgamal_utils.elgamal_encrypt(aes_key, el_pub)
        elgamal_utils.elgamal_decrypt(enc, el_priv, el_pub["p"])

    def bench_rabin():
        enc = rabin_utils.rabin_encrypt(aes_key, r_n)
        rabin_utils.rabin_decrypt(enc, r_p, r_q)

    def bench_aes():
        ct = aes_utils.aes_encrypt(plaintext, aes_key)
        aes_utils.aes_decrypt_bytes(ct, aes_key)

    results["ops"]["rsa_wrap_unwrap"] = _time_ms(bench_rsa, number=100)
    results["ops"]["elgamal_wrap_unwrap_educational"] = _time_ms(bench_elgamal, number=50)
    results["ops"]["rabin_wrap_unwrap_educational"] = _time_ms(bench_rabin, number=100)
    results["ops"]["aes256_gcm_1kib"] = _time_ms(bench_aes, number=200)

    print(json.dumps(results, indent=2))
    out = os.environ.get("SEALED_BENCH_OUT")
    if out:
        with open(out, "w") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
        print(f"Wrote {out}")


if __name__ == "__main__":
    main()
