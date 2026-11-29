#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEN Crypto - the post-quantum layer that hardens BEN Chain.

One thing up front so the name does not mislead you:
    Bitcoin's secp256k1 + ECDSA is NOT post-quantum. A quantum computer running Shor's algorithm
    recovers the private key from the public key in polynomial time, so a future quantum machine
    could drain any BTC address. The right move is therefore to add a layer on top of that scheme:
    keep the original stack unchanged (compatibility, verifying old transactions) and stack a
    post-quantum signature on it.

This file provides three things:

1) Hybrid signatures
   - layer one: secp256k1 / ECDSA, the Bitcoin curve, 256-bit
   - layer two: ML-DSA-87, the NIST FIPS 204 post-quantum standard, Level 5 (the highest)
   - verification requires BOTH layers. A quantum machine breaks the first but not the second;
     classic machines break neither. Two independent locks: losing one still leaves the other.

2) Post-quantum keystore
   - Argon2id (memory-hard KDF, resists GPU/ASIC brute force) derives a 256-bit key
   - AES-256-GCM authenticated encryption (tamper and forgery resistant)
   - Argon2id is memory-hard and Grover only square-roots the search space,
     so a 256-bit key keeps 128-bit strength under quantum attack.

3) A self-test command to confirm nothing is broken.

Usage:
  python ben_crypto.py selftest
  python ben_crypto.py keygen   --out mykey.json
  python ben_crypto.py seal     --in wallets.json --out wallets.vault --password "passphrase"
  python ben_crypto.py unseal   --in wallets.vault --out wallets.json --password "passphrase"

Honest security boundaries:
  - ML-DSA rests on hard lattice problems; no known quantum algorithm attacks it effectively;
    but post-quantum crypto was only standardized in 2024 and long-term risk is still being
    assessed, so ECDSA is kept alongside it rather than replaced.
  - "Unbreakable" does not exist in cryptography. What we can do is defeat the strongest known
    attacks and keep keys safe. Once a key leaks, no algorithm saves you.
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
import time

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from dilithium_py.ml_dsa import ML_DSA_87
from ecdsa import SECP256k1, SigningKey, VerifyingKey, BadSignatureError
from ecdsa.util import sigdecode_string, sigencode_string

# ---------------- parameters ----------------
PQ_ALG = "ML-DSA-87"          # FIPS 204, NIST security level 5 (the highest)
PQ_LEVEL = 5
ARGON_TIME = 4                # iterations
ARGON_MEM_MB = 256            # 256 MiB of memory by default; tune with --memory-mb
ARGON_PARALLEL = 4
MAGIC = b"BENVAULT1"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------- hybrid key ----------------
class HybridKey:
    """
    One key = two private keys:
      - ECDSA secp256k1 (the Bitcoin curve)
      - ML-DSA-87 (post-quantum)
    Address = first 38 hex chars of SHA-256(ECDSA pub || ML-DSA pub), prefixed BEN.
    """

    def __init__(self, ecdsa_sk_hex: str | None = None, mldsa_sk_hex: str | None = None):
        if ecdsa_sk_hex:
            self._ecdsa_sk = SigningKey.from_string(bytes.fromhex(ecdsa_sk_hex), curve=SECP256k1)
        else:
            self._ecdsa_sk = SigningKey.generate(curve=SECP256k1)

        if mldsa_sk_hex:
            self.mldsa_sk = bytes.fromhex(mldsa_sk_hex)
            self.mldsa_pub = ML_DSA_87.pk_from_sk(self.mldsa_sk)
        else:
            self.mldsa_pub, self.mldsa_sk = ML_DSA_87.keygen()

        self.ecdsa_pub = self._ecdsa_sk.verifying_key.to_string().hex()
        self.pq_pub = self.mldsa_pub.hex()
        self.address = self.address_of(self.ecdsa_pub, self.pq_pub)

    # ---- address ----
    @staticmethod
    def address_of(ecdsa_pub_hex: str, pq_pub_hex: str) -> str:
        digest = hashlib.sha256(bytes.fromhex(ecdsa_pub_hex) + bytes.fromhex(pq_pub_hex)).hexdigest()
        return "BEN" + digest[:38]

    # ---- signing (both layers) ----
    def sign(self, message: str) -> dict:
        """Sign message with both ECDSA and ML-DSA-87."""
        msg_bytes = message.encode("utf-8")
        ecdsa_sig = self._ecdsa_sk.sign_deterministic(
            msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string
        ).hex()
        pq_sig = ML_DSA_87.sign(self.mldsa_sk, msg_bytes).hex()
        return {"ecdsa": ecdsa_sig, "mldsa": pq_sig}

    @staticmethod
    def verify(ecdsa_pub_hex: str, pq_pub_hex: str, message: str, signature: dict) -> tuple[bool, str]:
        """Both layers must pass; returns (ok, reason)."""
        if not isinstance(signature, dict) or "ecdsa" not in signature or "mldsa" not in signature:
            return False, "signature payload incomplete (needs both ecdsa and mldsa)"
        msg_bytes = message.encode("utf-8")

        try:
            vk = VerifyingKey.from_string(bytes.fromhex(ecdsa_pub_hex), curve=SECP256k1)
            ok_ecdsa = vk.verify(
                bytes.fromhex(signature["ecdsa"]), msg_bytes,
                hashfunc=hashlib.sha256, sigdecode=sigdecode_string,
            )
        except (BadSignatureError, ValueError):
            ok_ecdsa = False
        if not ok_ecdsa:
            return False, "invalid ECDSA signature"

        try:
            ok_pq = ML_DSA_87.verify(bytes.fromhex(pq_pub_hex), msg_bytes, bytes.fromhex(signature["mldsa"]))
        except (ValueError, TypeError):
            ok_pq = False
        if not ok_pq:
            return False, "invalid ML-DSA-87 signature"

        return True, "ECDSA + ML-DSA-87 both valid"

    # ---- export / import ----
    def export_secret(self) -> dict:
        return {
            "alg": PQ_ALG,
            "level": PQ_LEVEL,
            "address": self.address,
            "ecdsa_secret": self._ecdsa_sk.to_string().hex(),
            "mldsa_secret": self.mldsa_sk.hex(),
            "ecdsa_pub": self.ecdsa_pub,
            "pq_pub": self.pq_pub,
        }

    @classmethod
    def from_secret(cls, data: dict) -> "HybridKey":
        return cls(data["ecdsa_secret"], data["mldsa_secret"])

    def public(self) -> dict:
        return {"address": self.address, "ecdsa_pub": self.ecdsa_pub, "pq_pub": self.pq_pub, "alg": PQ_ALG}


# ---------------- post-quantum keystore ----------------
def _derive_key(password: str, salt: bytes, mem_mb: int, t: int, p: int) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=mem_mb * 1024,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
    )


def seal(plaintext: bytes, password: str, mem_mb: int = ARGON_MEM_MB,
         t: int = ARGON_TIME, p: int = ARGON_PARALLEL, aead: str = "aes-256-gcm") -> bytes:
    """Encrypt arbitrary bytes with a passphrase + Argon2id + AES-256-GCM (or ChaCha20-Poly1305)."""
    if not password:
        raise ValueError("passphrase must not be empty; an empty passphrase is no lock at all")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = {
        "v": 1,
        "kdf": "argon2id",
        "mem_mb": mem_mb, "t": t, "p": p,
        "salt": salt.hex(),
        "aead": aead,
        "nonce": nonce.hex(),
        "aad": "BENVAULT/1",
    }
    key = _derive_key(password, salt, mem_mb, t, p)
    aad = canonical(header).encode("utf-8")
    if aead == "aes-256-gcm":
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    elif aead == "chacha20-poly1305":
        ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    else:
        raise ValueError("unsupported AEAD: " + aead)
    hdr_bytes = canonical(header).encode("utf-8")
    return MAGIC + len(hdr_bytes).to_bytes(4, "big") + hdr_bytes + ct


def unseal(blob: bytes, password: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("not a BEN keystore file (bad magic)")
    off = len(MAGIC)
    hlen = int.from_bytes(blob[off:off + 4], "big")
    off += 4
    header = json.loads(blob[off:off + hlen].decode("utf-8"))
    off += hlen
    ct = blob[off:]

    key = _derive_key(password, bytes.fromhex(header["salt"]),
                      header["mem_mb"], header["t"], header["p"])
    aad = canonical(header).encode("utf-8")
    nonce = bytes.fromhex(header["nonce"])
    if header["aead"] == "aes-256-gcm":
        return AESGCM(key).decrypt(nonce, ct, aad)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


# ---------------- CLI ----------------
def cmd_selftest(_args):
    print("=" * 68)
    print("  BEN Crypto self-test")
    print("=" * 68)

    t0 = time.time()
    key = HybridKey()
    print(f"\n[1] hybrid key generation {time.time()-t0:.2f}s")
    print(f"    address             {key.address}")
    print(f"    ECDSA public key    {len(key.ecdsa_pub)} hex chars (secp256k1, 64B)")
    print(f"    ML-DSA public key   {len(key.pq_pub)} hex chars ({len(key.mldsa_pub)}B)")
    print(f"    ML-DSA private key  {len(key.mldsa_sk)}B")

    msg = "BEN transfer: Alice->Bob 1x10^75 BEN"
    t0 = time.time()
    sig = key.sign(msg)
    print(f"\n[2] hybrid signing      {time.time()-t0:.2f}s")
    print(f"    ECDSA signature     {len(sig['ecdsa'])} hex chars")
    print(f"    ML-DSA signature    {len(sig['mldsa'])} hex chars ({len(sig['mldsa'])//2}B)")

    t0 = time.time()
    ok, why = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, sig)
    print(f"[3] both verify        {ok} ({why})  {time.time()-t0:.2f}s")

    ok2, why2 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg + " ", sig)
    print(f"[4] one char changed   {ok2} ({why2})   -> must be False")

    bad = dict(sig)
    flip = "0" if sig["mldsa"][0] != "0" else "1"
    bad["mldsa"] = flip + sig["mldsa"][1:]
    ok3, why3 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, bad)
    print(f"[5] forged PQ signature      {ok3} ({why3})  -> must be False")

    sig2 = key.sign("another message")
    forged = {"ecdsa": sig2["ecdsa"], "mldsa": sig["mldsa"]}
    ok4, why4 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, forged)
    print(f"[6] PQ signature from elsewhere {ok4} ({why4}) -> must be False")

    # quantum attack sim: Shor broke ECDSA, attacker holds the ECDSA key
    print(f"\n[7] quantum attack sim (Shor breaks ECDSA)")
    ecdsa_only_sig = key._ecdsa_sk.sign_deterministic(
        msg.encode(), hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    pq_random = secrets.token_bytes(4627).hex()
    ok5, why5 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg,
                                 {"ecdsa": ecdsa_only_sig, "mldsa": pq_random})
    print(f"    valid ECDSA + forged ML-DSA -> {ok5} ({why5}) -> must be False")

    # keystore
    print(f"\n[8] post-quantum keystore (Argon2id 64MiB + AES-256-GCM, small params for the test)")
    payload = canonical(key.export_secret()).encode("utf-8")
    t0 = time.time()
    vault = seal(payload, "CorrectHorseBatteryStaple", mem_mb=64)
    print(f"    seal                {time.time()-t0:.2f}s, {len(payload)}B -> {len(vault)}B")
    t0 = time.time()
    back = unseal(vault, "CorrectHorseBatteryStaple")
    print(f"    unseal              {time.time()-t0:.2f}s, restored identical {back == payload}")

    try:
        unseal(vault, "wrong-password")
        print("    wrong passphrase   opened anyway (BAD)")
    except Exception as e:
        print(f"    wrong passphrase   rejected ({type(e).__name__})")

    tampered = bytearray(vault)
    tampered[-1] ^= 0x01
    try:
        unseal(bytes(tampered), "CorrectHorseBatteryStaple")
        print("    tampered cipher    opened anyway (BAD)")
    except Exception as e:
        print(f"    tampered cipher    rejected ({type(e).__name__})")

    print(f"\nAll self-checks finished.")
    return 0


def cmd_keygen(args):
    key = HybridKey()
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(key.export_secret(), f, ensure_ascii=False, indent=2)
    print(f"hybrid key written -> {args.out}")
    print(f"address {key.address}")
    print("WARNING: this file holds plaintext private keys. Seal it now or move it to offline media.")


def cmd_seal(args):
    if not os.path.exists(args.infile):
        print(f"input file not found: {args.infile}")
        return 1
    data = open(args.infile, "rb").read()
    t0 = time.time()
    blob = seal(data, args.password, mem_mb=args.memory_mb, aead=args.aead)
    with open(args.out, "wb") as f:
        f.write(blob)
    print(f"sealed {args.infile} -> {args.out} ({len(data)}B -> {len(blob)}B, {time.time()-t0:.2f}s)")
    return 0


def cmd_unseal(args):
    if not os.path.exists(args.infile):
        print(f"input file not found: {args.infile}")
        return 1
    blob = open(args.infile, "rb").read()
    t0 = time.time()
    try:
        data = unseal(blob, args.password)
    except Exception as e:
        print(f"unseal failed: {type(e).__name__} -- wrong passphrase or tampered file")
        return 2
    with open(args.out, "wb") as f:
        f.write(data)
    print(f"unsealed -> {args.out} ({len(blob)}B -> {len(data)}B, {time.time()-t0:.2f}s)")
    return 0


def main():
    p = argparse.ArgumentParser(description="BEN Crypto - hybrid signatures + post-quantum keystore")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("selftest").set_defaults(func=cmd_selftest)

    kg = sub.add_parser("keygen")
    kg.add_argument("--out", default="ben_key.json")
    kg.set_defaults(func=cmd_keygen)

    sl = sub.add_parser("seal")
    sl.add_argument("--in", dest="infile", required=True)
    sl.add_argument("--out", required=True)
    sl.add_argument("--password", required=True)
    sl.add_argument("--memory-mb", type=int, default=ARGON_MEM_MB)
    sl.add_argument("--aead", default="aes-256-gcm", choices=["aes-256-gcm", "chacha20-poly1305"])
    sl.set_defaults(func=cmd_seal)

    us = sub.add_parser("unseal")
    us.add_argument("--in", dest="infile", required=True)
    us.add_argument("--out", required=True)
    us.add_argument("--password", required=True)
    us.set_defaults(func=cmd_unseal)

    args = p.parse_args()
    if not getattr(args, "func", None):
        p.print_help()
        return 0
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
