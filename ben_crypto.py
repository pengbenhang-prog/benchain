#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEN Crypto — the post-quantum layer under BEN.

Bitcoin's secp256k1 + ECDSA is not post-quantum. Shor's algorithm recovers the
private key from a public key in polynomial time, so a future quantum machine
could drain any address whose key it can see. The fix is not to replace
secp256k1 but to stack a second signature on top of it:

    signature = ECDSA(secp256k1)  +  ML-DSA-87 (FIPS 204, level 5)

Verification requires both. A quantum attacker breaks the first and still has
to break the lattice scheme; a classical attacker breaks neither.

The keystore uses Argon2id (memory-hard KDF) plus AES-256-GCM or
ChaCha20-Poly1305, so a stolen file is useless without the passphrase.

Commands:
  python ben_crypto.py selftest
  python ben_crypto.py keygen  --out mykey.json
  python ben_crypto.py seal    --in wallets.json --out wallets.vault --password "..."
  python ben_crypto.py unseal  --in wallets.vault --out wallets.json --password "..."
"""

import argparse
import hashlib
import hmac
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

PQ_ALG = "ML-DSA-87"
PQ_LEVEL = 5
ARGON_TIME = 4
ARGON_MEM_MB = 256
ARGON_PARALLEL = 4
MAGIC = b"BENVAULT1"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class HybridKey:
    """One address, two private keys.

    address = "BEN" + sha256(ecdsa_pub || mldsa_pub)[:38]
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

    @staticmethod
    def address_of(ecdsa_pub_hex: str, pq_pub_hex: str) -> str:
        digest = hashlib.sha256(bytes.fromhex(ecdsa_pub_hex) + bytes.fromhex(pq_pub_hex)).hexdigest()
        return "BEN" + digest[:38]

    def sign(self, message: str) -> dict:
        msg_bytes = message.encode("utf-8")
        ecdsa_sig = self._ecdsa_sk.sign_deterministic(
            msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string
        ).hex()
        pq_sig = ML_DSA_87.sign(self.mldsa_sk, msg_bytes).hex()
        return {"ecdsa": ecdsa_sig, "mldsa": pq_sig}

    @staticmethod
    def verify(ecdsa_pub_hex: str, pq_pub_hex: str, message: str, signature: dict) -> tuple[bool, str]:
        if not isinstance(signature, dict) or "ecdsa" not in signature or "mldsa" not in signature:
            return False, "签名字段残缺（必须是 ecdsa + mldsa 两重）"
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
            return False, "ECDSA 签名无效"

        try:
            ok_pq = ML_DSA_87.verify(bytes.fromhex(pq_pub_hex), msg_bytes, bytes.fromhex(signature["mldsa"]))
        except (ValueError, TypeError):
            ok_pq = False
        if not ok_pq:
            return False, "ML-DSA-87 抗量子签名无效"

        return True, "ECDSA ✓ + ML-DSA-87 ✓"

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
    if not password:
        raise ValueError("口令不能为空——空口令等于没锁")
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
        raise ValueError("不支持的 AEAD：" + aead)
    hdr_bytes = canonical(header).encode("utf-8")
    return MAGIC + len(hdr_bytes).to_bytes(4, "big") + hdr_bytes + ct


def unseal(blob: bytes, password: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("不是 BEN 密钥库文件（魔数不符）")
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


def cmd_selftest(_args):
    print("=" * 68)
    print("  BEN Crypto selftest")
    print("=" * 68)

    t0 = time.time()
    key = HybridKey()
    print("\n[1] keygen            %.2fs" % (time.time() - t0))
    print("    address           %s" % key.address)
    print("    ecdsa pub         %d hex chars" % len(key.ecdsa_pub))
    print("    mldsa pub         %d bytes" % len(key.mldsa_pub))
    print("    mldsa sk          %d bytes" % len(key.mldsa_sk))

    msg = "BEN-transfer: Alice->Bob 1e75 BEN"
    t0 = time.time()
    sig = key.sign(msg)
    print("\n[2] dual sign         %.2fs" % (time.time() - t0))
    print("    ecdsa sig         %d hex" % len(sig["ecdsa"]))
    print("    mldsa sig         %d bytes" % (len(sig["mldsa"]) // 2))

    t0 = time.time()
    ok, why = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, sig)
    print("[3] verify both       %s (%s)  %.2fs" % (ok, why, time.time() - t0))

    ok2, why2 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg + " ", sig)
    print("[4] one char changed  %s (%s)   must be False" % (ok2, why2))

    bad = dict(sig)
    flip = "0" if sig["mldsa"][0] != "0" else "1"
    bad["mldsa"] = flip + sig["mldsa"][1:]
    ok3, why3 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, bad)
    print("[5] forged pq sig     %s (%s)  must be False" % (ok3, why3))

    sig2 = key.sign("another message")
    forged = {"ecdsa": sig2["ecdsa"], "mldsa": sig["mldsa"]}
    ok4, why4 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, forged)
    print("[6] swapped pq sig    %s (%s) must be False" % (ok4, why4))

    print("\n[7] quantum attacker: ECDSA broken, ML-DSA not")
    ecdsa_only_sig = key._ecdsa_sk.sign_deterministic(
        msg.encode(), hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    pq_random = secrets.token_bytes(4627).hex()
    ok5, why5 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg,
                                 {"ecdsa": ecdsa_only_sig, "mldsa": pq_random})
    print("    valid ECDSA + random ML-DSA -> %s (%s) must be False" % (ok5, why5))

    print("\n[8] keystore (Argon2id 64MiB + AES-256-GCM)")
    payload = canonical(key.export_secret()).encode("utf-8")
    t0 = time.time()
    vault = seal(payload, "CorrectHorseBatteryStaple", mem_mb=64)
    print("    sealed            %.2fs, %dB -> %dB" % (time.time() - t0, len(payload), len(vault)))
    t0 = time.time()
    back = unseal(vault, "CorrectHorseBatteryStaple")
    print("    opened            %.2fs, identical: %s" % (time.time() - t0, back == payload))

    try:
        unseal(vault, "wrong-password")
        print("    wrong pass        OPENED (bad)")
    except Exception as e:  # noqa: BLE001
        print("    wrong pass        rejected (%s)" % type(e).__name__)

    tampered = bytearray(vault)
    tampered[-1] ^= 0x01
    try:
        unseal(bytes(tampered), "CorrectHorseBatteryStaple")
        print("    tampered blob     OPENED (bad)")
    except Exception as e:  # noqa: BLE001
        print("    tampered blob     rejected (%s)" % type(e).__name__)

    print("\ndone.")
    return 0


def cmd_keygen(args):
    key = HybridKey()
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(key.export_secret(), f, ensure_ascii=False, indent=2)
    print("key written to %s" % args.out)
    print("address %s" % key.address)
    print("warning: this file holds plaintext private keys.")


def cmd_seal(args):
    if not os.path.exists(args.infile):
        print("no such file: %s" % args.infile)
        return 1
    data = open(args.infile, "rb").read()
    t0 = time.time()
    blob = seal(data, args.password, mem_mb=args.memory_mb, aead=args.aead)
    with open(args.out, "wb") as f:
        f.write(blob)
    print("sealed %s -> %s (%dB -> %dB, %.2fs)" % (args.infile, args.out, len(data), len(blob), time.time() - t0))
    return 0


def cmd_unseal(args):
    if not os.path.exists(args.infile):
        print("no such file: %s" % args.infile)
        return 1
    blob = open(args.infile, "rb").read()
    t0 = time.time()
    try:
        data = unseal(blob, args.password)
    except Exception as e:  # noqa: BLE001
        print("unseal failed: %s - wrong passphrase or tampered file" % type(e).__name__)
        return 2
    with open(args.out, "wb") as f:
        f.write(data)
    print("unsealed -> %s (%dB -> %dB, %.2fs)" % (args.out, len(blob), len(data), time.time() - t0))
    return 0


def main():
    p = argparse.ArgumentParser(description="BEN Crypto - dual signatures and keystore")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("selftest").set_defaults(func=cmd_selftest)

    kg = sub.add_parser("keygen"); kg.add_argument("--out", default="ben_key.json"); kg.set_defaults(func=cmd_keygen)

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
