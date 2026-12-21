"""Micro-benchmark of the signature algorithms a WebAuthn RP verifies.

Measures sign and verify time for ES256 (ECDSA P-256), RS256 (RSA-2048 PKCS#1 v1.5)
and EdDSA (Ed25519) over a WebAuthn-sized message (37-byte authenticatorData plus
a 32-byte clientDataJSON hash), and reports signature sizes.
"""
import argparse
import json
import os
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

MSG = os.urandom(37 + 32)


def bench(sign, verify, n):
    sig = sign()
    ts, tv = [], []
    for _ in range(n):
        t0 = time.perf_counter(); s = sign(); ts.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); verify(s); tv.append(time.perf_counter() - t0)
    us = lambda xs: {"median_us": statistics.median(xs) * 1e6, "mean_us": statistics.fmean(xs) * 1e6}
    return {"sign": us(ts), "verify": us(tv), "signature_bytes": len(sig)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=2000)
    ap.add_argument("--out", default="../results")
    a = ap.parse_args()
    ek = ec.generate_private_key(ec.SECP256R1())
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dk = ed25519.Ed25519PrivateKey.generate()
    res = {
        "ES256": bench(lambda: ek.sign(MSG, ec.ECDSA(hashes.SHA256())),
                       lambda s: ek.public_key().verify(s, MSG, ec.ECDSA(hashes.SHA256())), a.n),
        "RS256": bench(lambda: rk.sign(MSG, padding.PKCS1v15(), hashes.SHA256()),
                       lambda s: rk.public_key().verify(s, MSG, padding.PKCS1v15(), hashes.SHA256()), a.n),
        "EdDSA": bench(lambda: dk.sign(MSG), lambda s: dk.public_key().verify(s, MSG), a.n),
        "iterations": a.n,
    }
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "crypto_results.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
