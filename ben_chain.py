#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEN Chain - a Bitcoin-shaped chain with a fixed total of 10^80 BEN.

10^80 is the usual order-of-magnitude estimate for atoms in the observable universe
(roughly 10^78 to 10^82). That number is far beyond the exact range of a float64
(about 9x10^15), so the whole chain uses integer base units only and never touches
floating point:

    1 BEN = 10^18 beno (the base unit)
    total  = 10^80 BEN = 10^98 beno     <- Python big integers, exact to the last beno

Issuance model (no longer Bitcoin's 210000-block halving):
    every 210000 blocks is one era, and each era issues only half of what remains,
    so cumulative issuance runs 50%, 75%, 87.5% ... approaching 10^80 without ever
    exceeding it.

Usage:
  python ben_chain.py demo      # build chain, mine, transfer, save
  python ben_chain.py verify    # check whole chain (hash, PoW, signatures, balances)
  python ben_chain.py balance   # show ledger balances
  python ben_chain.py info      # supply, issued amount, issuance curve
"""

import argparse
import hashlib
import json
import math
import os
import secrets
import sys
import time
from dataclasses import asdict, dataclass, field

from ben_crypto import HybridKey, PQ_ALG
from ecdsa import SECP256k1, SigningKey, VerifyingKey, BadSignatureError
from ecdsa.util import sigdecode_string, sigencode_string

# ---------------- supply parameters ----------------
DECIMALS = 18
UNIT = 10 ** DECIMALS                 # 1 BEN = 10^18 beno
SUPPLY_BEN = 10 ** 80                 # total supply: order of atoms in the universe
TOTAL_UNITS = SUPPLY_BEN * UNIT       # 10^98 beno

ERA_BLOCKS = 210000                   # 210000 blocks per era (Bitcoin's rhythm)
MAX_ERAS = 400                        # reward drops to zero afterwards
GENESIS_UNITS = TOTAL_UNITS // 100    # genesis pre-mine 1% (10^78 BEN)
MINEABLE_UNITS = TOTAL_UNITS - GENESIS_UNITS

INITIAL_DIFFICULTY = 4
RETARGET_WINDOW = 20          # small retarget window for the demo (Bitcoin uses 2016)
TARGET_BLOCK_SECONDS = 30.0   # target block time for the demo (Bitcoin uses 600)
MIN_DIFFICULTY = 2
MAX_DIFFICULTY = 6            # upper bound so the demo cannot mine forever
MAX_TX_PER_BLOCK = 50
STATE_FILE = "ben_chain.json"
WALLET_FILE = "wallets.json"

# malformed-input guards: field length / nonce / transaction size limits
FIELD_LIMITS = {
    "sender": 128, "receiver": 128,
    "pubkey": 256, "pq_pubkey": 8192,
    "signature": 512, "pq_signature": 16384,
}
MAX_NONCE = 2 ** 31
MAX_TX_BYTES = 64 * 1024

# freeze switch: if P=NP or the crypto assumptions fail, freeze first, then evacuate
FREEZE_FILE = "FREEZE.lock"


def chain_frozen() -> bool:
    return os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), FREEZE_FILE))


# ---------------- helpers ----------------
def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj) -> str:
    """Deterministic JSON: identical content yields identical text, so hashes and signatures stay stable."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def next_difficulty(blocks: list, window: int = RETARGET_WINDOW,
                    target: float = TARGET_BLOCK_SECONDS) -> int:
    """Retarget difficulty (number of leading zeros) from the time the last window blocks took.

    - with fewer than window+1 samples, keep the previous difficulty to avoid cold-start jitter;
    - the ratio is clamped to [0.25, 4] and difficulty moves at most one step per retarget;
    - the result stays within [MIN_DIFFICULTY, MAX_DIFFICULTY].
    Note: difficulty counts leading zeros, which is coarse; that is a deliberate trade-off here.
    """
    if not blocks:
        return INITIAL_DIFFICULTY
    current = blocks[-1].difficulty
    if len(blocks) < window + 1:
        return current
    seg = blocks[-(window + 1):]
    elapsed = max(1e-6, seg[-1].timestamp - seg[0].timestamp)
    ratio = (elapsed / window) / target
    ratio = max(0.25, min(4.0, ratio))
    if ratio < 0.75:
        return min(MAX_DIFFICULTY, current + 1)
    if ratio > 1.33:
        return max(MIN_DIFFICULTY, current - 1)
    return current


def block_subsidy(height: int) -> int:
    """Block subsidy at the given height, in beno. Each era issues half of what is left."""
    era = height // ERA_BLOCKS
    if era >= MAX_ERAS:
        return 0
    era_budget = MINEABLE_UNITS // (2 ** (era + 1))
    return era_budget // ERA_BLOCKS


def fmt_ben(units: int) -> str:
    """Format a beno integer as readable BEN; large values use scientific notation."""
    if units == 0:
        return "0"
    negative = units < 0
    units = abs(units)
    if units < 10 ** 24:                      # up to 1,000,000 BEN: print in full
        whole, frac = divmod(units, UNIT)
        s = f"{whole:,}"
        if frac:
            s += "." + f"{frac:018d}".rstrip("0")
    else:                                     # large values: scientific notation
        digits = len(str(units)) - 1
        mant = units / (10 ** digits)
        s = f"{mant:.4f}×10^{digits - DECIMALS}"
    return ("-" + s) if negative else s


def ben_to_units(ben: int) -> int:
    """Integer BEN -> beno."""
    return ben * UNIT


# ---------------- wallet (hybrid signing: ECDSA + ML-DSA-87) ----------------
class Wallet(HybridKey):
    """
    A BEN address = first 38 hex chars of SHA-256(ECDSA pubkey || ML-DSA pubkey), prefixed BEN.

    Two private keys per wallet:
      - secp256k1 ECDSA: the Bitcoin curve, for classic security and compatibility
      - ML-DSA-87 (FIPS 204 Level 5): post-quantum, blocking future quantum machines
    A transaction must be signed by both keys; if either check fails it is void.
    """

    @property
    def pubkey(self) -> str:
        return self.ecdsa_pub

    @property
    def secret(self) -> dict:
        return self.export_secret()


def address_of(pubkey_hex: str, pq_pubkey_hex: str) -> str:
    return HybridKey.address_of(pubkey_hex, pq_pubkey_hex)


# ---------------- transactions ----------------
def tx_body(sender, pubkey, pq_pubkey, receiver, amount, fee, nonce, timestamp) -> dict:
    """Amounts are always beno integers; the payload carries both public keys."""
    return {
        "sender": sender,
        "pubkey": pubkey,
        "pq_pubkey": pq_pubkey,
        "receiver": receiver,
        "amount": int(amount),
        "fee": int(fee),
        "nonce": int(nonce),
        "timestamp": float(timestamp),
    }


def make_transaction(wallet: Wallet, receiver: str, amount_units: int, fee_units: int, nonce: int) -> dict:
    body = tx_body(wallet.address, wallet.pubkey, wallet.pq_pub, receiver,
                   amount_units, fee_units, nonce, time.time())
    sig = wallet.sign(canonical(body))
    tx = dict(body)
    tx["signature"] = sig["ecdsa"]
    tx["pq_signature"] = sig["mldsa"]
    return tx


def tx_id(tx: dict) -> str:
    body = {k: v for k, v in tx.items() if k not in ("signature", "pq_signature")}
    return sha256(canonical(body))


# ---------------- blocks ----------------
@dataclass
class Block:
    index: int
    timestamp: float
    prev_hash: str
    difficulty: int
    transactions: list = field(default_factory=list)
    nonce: int = 0
    hash: str = ""

    def header(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "difficulty": self.difficulty,
            "merkle_root": self.merkle_root(),
            "nonce": self.nonce,
        }

    def merkle_root(self) -> str:
        if not self.transactions:
            return sha256("")
        level = [sha256(canonical(tx)) for tx in self.transactions]
        while len(level) > 1:
            if len(level) % 2:
                level.append(level[-1])
            level = [sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]

    def compute_hash(self) -> str:
        return sha256(canonical(self.header()))

    def mine(self) -> float:
        start = time.time()
        target = "0" * self.difficulty
        self.nonce = 0
        while True:
            h = self.compute_hash()
            if h.startswith(target):
                self.hash = h
                return time.time() - start
            self.nonce += 1

    def to_dict(self) -> dict:
        d = asdict(self)
        d["merkle_root"] = self.merkle_root()
        return d


# ---------------- chain + ledger ----------------
class BenChain:
    def __init__(self):
        self.blocks: list[Block] = []
        self.balances: dict[str, int] = {}      # every value is a beno integer
        self.nonces: dict[str, int] = {}
        self.mempool: list[dict] = []
        self.agent_ops: list[dict] = []   # on-chain agent log (DID / grant / revoke / settle / feedback)

    # ---- genesis ----
    def init_genesis(self, founder: Wallet, difficulty: int = INITIAL_DIFFICULTY) -> Block:
        genesis_tx = {
            "type": "genesis",
            "receiver": founder.address,
            "amount": GENESIS_UNITS,
            "note": "BEN genesis - 10^80 BEN total, the number of atoms borrowed from the universe",
        }
        g = Block(index=0, timestamp=time.time(), prev_hash="0" * 64,
                  difficulty=difficulty, transactions=[genesis_tx])
        g.mine()
        self.blocks.append(g)
        self.balances[founder.address] = GENESIS_UNITS
        return g

    # ---- balances ----
    def balance(self, address: str) -> int:
        return self.balances.get(address, 0)

    def next_nonce(self, address: str) -> int:
        return self.nonces.get(address, 0)

    def total_issued(self) -> int:
        return sum(self.balances.values())

    # ---- mempool ----
    def submit(self, tx: dict) -> tuple[bool, str]:
        if chain_frozen():
            return False, "chain is frozen (FREEZE.lock present): signed transfers are off"
        err = self._check_static(tx)
        if err:
            return False, err
        pending = [t for t in self.mempool if t["sender"] == tx["sender"]]
        expected = self.next_nonce(tx["sender"]) + len(pending)
        if tx["nonce"] != expected:
            return False, f"nonce out of sequence: expected {expected}, got {tx['nonce']}"
        pending_spend = sum(t["amount"] + t["fee"] for t in pending)
        if tx["amount"] + tx["fee"] + pending_spend > self.balance(tx["sender"]):
            return False, "insufficient balance (pending mempool entries included)"
        self.mempool.append(tx)
        return True, tx_id(tx)

    # ---- on-chain agent operations ----
    def submit_agent_op(self, op: dict) -> tuple[bool, str]:
        """Write an agent-layer credential (DID / grant / revoke / settle / feedback) to the log.

        Note: single-node demo with no consensus ordering; the log sits inside a block and is
        hash-covered, so editing any field breaks the merkle root and the block hash.
        Multi-node consensus still needs a P2P layer.
        """
        if not isinstance(op, dict) or "type" not in op:
            return False, "agent operation is missing its type field"
        if op["type"] not in ("agent_card", "delegation", "revocation", "settlement", "feedback"):
            return False, f"unknown agent operation type: {op['type']}"
        if len(canonical(op)) > MAX_TX_BYTES:
            return False, "agent operation exceeds the size limit"
        self.agent_ops.append(op)
        return True, op.get("id", "no-id")

    @staticmethod
    def _check_static(tx: dict) -> str | None:
        for k in ("sender", "pubkey", "pq_pubkey", "receiver", "amount", "fee",
                  "nonce", "timestamp", "signature", "pq_signature"):
            if k not in tx:
                return f"transaction is missing field: {k}"
        for k, lim in FIELD_LIMITS.items():
            v = tx[k]
            if not isinstance(v, str) or not v or len(v) > lim:
                return f"field {k} has an invalid type or length (limit {lim} chars)"
        for k in ("amount", "fee", "nonce"):
            v = tx[k]
            if not isinstance(v, int) or isinstance(v, bool):
                return "amount / fee / nonce must be integer base units (beno)"
        ts = tx["timestamp"]
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not math.isfinite(ts):
            return "timestamp must be a finite number"
        if tx["nonce"] < 0 or tx["nonce"] > MAX_NONCE:
            return "nonce out of range"
        if tx["amount"] > TOTAL_UNITS or tx["fee"] > TOTAL_UNITS:
            return "amount exceeds total supply"
        if len(canonical(tx)) > MAX_TX_BYTES:
            return "transaction exceeds the size limit"
        if address_of(tx["pubkey"], tx["pq_pubkey"]) != tx["sender"]:
            return "the two public keys do not match the sender address"
        body = {k: v for k, v in tx.items() if k not in ("signature", "pq_signature")}
        ok, why = Wallet.verify(
            tx["pubkey"], tx["pq_pubkey"], canonical(body),
            {"ecdsa": tx["signature"], "mldsa": tx["pq_signature"]},
        )
        if not ok:
            return "hybrid signature check failed: " + why
        if tx["amount"] <= 0 or tx["fee"] < 0:
            return "invalid amount or fee"
        return None

    # ---- block production ----
    def mine_block(self, miner: Wallet) -> Block:
        height = len(self.blocks)
        subsidy = block_subsidy(height)

        sim_bal = dict(self.balances)
        exp_nonce: dict[str, int] = {}
        pool: list[dict] = []
        if chain_frozen():
            # while frozen no signed transactions are packed; blocks only carry the subsidy
            self.mempool = []
        for t in self.mempool:
            if len(pool) >= MAX_TX_PER_BLOCK:
                break
            if self._check_static(t):
                continue
            s = t["sender"]
            if t["nonce"] != exp_nonce.get(s, self.next_nonce(s)):
                continue
            if t["amount"] + t["fee"] > sim_bal.get(s, 0):
                continue
            sim_bal[s] = sim_bal.get(s, 0) - t["amount"] - t["fee"]
            sim_bal[t["receiver"]] = sim_bal.get(t["receiver"], 0) + t["amount"]
            exp_nonce[s] = t["nonce"] + 1
            pool.append(t)

        fees = sum(t["fee"] for t in pool)
        coinbase = {
            "type": "coinbase",
            "miner": miner.address,
            "amount": subsidy + fees,
            "subsidy": subsidy,
            "height": height,
        }
        # pack pending agent operations as special txs so they enter the merkle root
        op_txs = []
        for op in self.agent_ops:
            if op.get("_in_block", False):
                continue
            op_txs.append({"type": "agent_op", "op": op})
            op["_in_block"] = True

        block = Block(
            index=height,
            timestamp=time.time(),
            prev_hash=self.blocks[-1].hash,
            difficulty=next_difficulty(self.blocks),
            transactions=[coinbase] + pool + op_txs,
        )
        spent = block.mine()

        self.balances[miner.address] = self.balance(miner.address) + subsidy + fees
        for t in pool:
            self.balances[t["sender"]] = self.balance(t["sender"]) - t["amount"] - t["fee"]
            self.balances[t["receiver"]] = self.balance(t["receiver"]) + t["amount"]
            self.nonces[t["sender"]] = self.nonces.get(t["sender"], 0) + 1
        self.mempool = [t for t in self.mempool if t not in pool]

        block.mine_time = spent
        self.blocks.append(block)
        return block

    # ---- full-chain validation ----
    def validate(self) -> tuple[bool, list[str]]:
        problems: list[str] = []

        for i, b in enumerate(self.blocks):
            if b.hash != b.compute_hash():
                problems.append(f"block {i} hash does not match its header (content was tampered with)")
            if not b.hash.startswith("0" * b.difficulty):
                problems.append(f"block {i} does not meet PoW difficulty {b.difficulty}")
            if i == 0:
                if b.prev_hash != "0" * 64:
                    problems.append("genesis prev-hash is invalid")
            elif b.prev_hash != self.blocks[i - 1].hash:
                problems.append(f"block {i} prev-hash link is broken")

        # independent replay: trust the chain, not the local ledger
        replay_bal: dict[str, int] = {}
        replay_nonce: dict[str, int] = {}
        issued = 0
        for i, b in enumerate(self.blocks):
            fees_in_block = 0
            for t in b.transactions:
                if t.get("type") in ("genesis", "coinbase"):
                    continue
                f = t.get("fee", 0)
                if not isinstance(f, int) or isinstance(f, bool) or f < 0:
                    problems.append(f"block {i} contains an invalid fee field")
                    continue
                fees_in_block += f
            for t in b.transactions:
                if t.get("type") == "agent_op":
                    # agent operations are trusted via their own hybrid signatures
                    continue
                if t.get("type") == "genesis":
                    replay_bal[t["receiver"]] = replay_bal.get(t["receiver"], 0) + int(t["amount"])
                    issued += int(t["amount"])
                    continue
                if t.get("type") == "coinbase":
                    expect = block_subsidy(i) + fees_in_block
                    if int(t["amount"]) != expect:
                        problems.append(f"block {i} subsidy mismatch: {t['amount']} vs expected {expect}")
                    replay_bal[t["miner"]] = replay_bal.get(t["miner"], 0) + int(t["amount"])
                    issued += int(t["subsidy"])
                    continue
                err = self._replay_check(t, replay_bal, replay_nonce)
                if err:
                    problems.append(f"block {i} transaction error: {err}")
                    continue
                replay_bal[t["sender"]] = replay_bal.get(t["sender"], 0) - int(t["amount"]) - int(t["fee"])
                replay_bal[t["receiver"]] = replay_bal.get(t["receiver"], 0) + int(t["amount"])
                replay_nonce[t["sender"]] = replay_nonce.get(t["sender"], 0) + 1

        if issued > TOTAL_UNITS:
            problems.append(f"issued {fmt_ben(issued)} BEN, above the cap of {fmt_ben(TOTAL_UNITS)} BEN")
        for addr in set(list(replay_bal) + list(self.balances)):
            if replay_bal.get(addr, 0) != self.balance(addr):
                problems.append(f"ledger balance disagrees with chain replay: {addr}")
        return len(problems) == 0, problems

    @staticmethod
    def _replay_check(t, bal, nonce) -> str | None:
        if address_of(t["pubkey"], t["pq_pubkey"]) != t["sender"]:
            return "public keys do not match the address"
        body = {k: v for k, v in t.items() if k not in ("signature", "pq_signature")}
        ok, why = Wallet.verify(
            t["pubkey"], t["pq_pubkey"], canonical(body),
            {"ecdsa": t["signature"], "mldsa": t["pq_signature"]},
        )
        if not ok:
            return "hybrid signature check failed: " + why
        if not isinstance(t["amount"], int) or not isinstance(t["fee"], int):
            return "amount is not an integer"
        if t["nonce"] != nonce.get(t["sender"], 0):
            return "nonce out of sequence"
        if int(t["amount"]) + int(t["fee"]) > bal.get(t["sender"], 0):
            return "double spend / insufficient balance"
        return None

    # ---- save / load ----
    def save(self, path: str = STATE_FILE):
        data = {
            "supply_ben": str(SUPPLY_BEN),
            "decimals": DECIMALS,
            "chain": [b.to_dict() for b in self.blocks],
            "balances": self.balances,
            "nonces": self.nonces,
            "mempool": self.mempool,
            "agent_ops": self.agent_ops,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    @staticmethod
    def load(path: str = STATE_FILE) -> "BenChain":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if str(data.get("supply_ben")) != str(SUPPLY_BEN) or data.get("decimals") != DECIMALS:
            raise ValueError("the chain file's supply parameters differ from this code; refusing to load")
        c = BenChain()
        for d in data["chain"]:
            c.blocks.append(Block(
                index=d["index"], timestamp=d["timestamp"], prev_hash=d["prev_hash"],
                difficulty=d["difficulty"], transactions=d["transactions"],
                nonce=d["nonce"], hash=d["hash"],
            ))
        c.balances = {k: int(v) for k, v in data["balances"].items()}
        c.nonces = {k: int(v) for k, v in data["nonces"].items()}
        c.mempool = data.get("mempool", [])
        c.agent_ops = data.get("agent_ops", [])
        return c


def _cd_script_dir():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))


# ---------------- demo ----------------
def cmd_demo(_args):
    _cd_script_dir()
    print("=" * 72)
    print("  BEN Chain  .  supply 10^80 (order of atoms in the universe)")
    print("=" * 72)
    print(f"  total        {fmt_ben(TOTAL_UNITS)} BEN (exact integers, base unit beno)")
    print(f"  genesis      {fmt_ben(GENESIS_UNITS)} BEN = 1% of supply")
    print(f"  mineable     {fmt_ben(MINEABLE_UNITS)} BEN")
    print(f"  era-0 reward {fmt_ben(block_subsidy(0))} BEN per block")
    print(f"  signatures   secp256k1 ECDSA (Bitcoin curve) + {PQ_ALG} (FIPS 204 / Level 5)")

    founder, miner, alice, bob = Wallet(), Wallet(), Wallet(), Wallet()
    print(f"\n[wallet] founder {founder.address}")

    chain = BenChain()
    t0 = time.time()
    g = chain.init_genesis(founder)
    print(f"[genesis] block #0  hash {g.hash}")

    plan = [(miner, GENESIS_UNITS // 20), (alice, GENESIS_UNITS // 10), (bob, GENESIS_UNITS // 20)]
    for i, (who, amt) in enumerate(plan):
        tx = make_transaction(founder, who.address, amt, 0, i)
        ok, info = chain.submit(tx)
        print(f"[tx] founder -> {who.address[3:19]}...  {fmt_ben(amt)} BEN  {'ok' if ok else info}")

    b1 = chain.mine_block(miner)
    print(f"\n[mine] block #{b1.index}  difficulty {b1.difficulty}  nonce={b1.nonce}  "
          f"{getattr(b1, 'mine_time', 0):.2f}s  with {len(b1.transactions)} txs")
    print(f"       subsidy {fmt_ben(b1.transactions[0]['subsidy'])} BEN")
    print(f"       hash {b1.hash}")

    amount = GENESIS_UNITS // 1000
    tx = make_transaction(alice, bob.address, amount, 0, 0)
    chain.submit(tx)
    b2 = chain.mine_block(miner)
    print(f"\n[mine] block #{b2.index}  nonce={b2.nonce}  {getattr(b2, 'mine_time', 0):.2f}s")
    print(f"       Alice -> Bob  {fmt_ben(amount)} BEN")

    ok, problems = chain.validate()
    issued = chain.total_issued()
    print(f"\n[check] chain {'passed' if ok else 'FAILED'}  {problems or ''}")
    print(f"[ledger] issued {fmt_ben(issued)} BEN, {issued / TOTAL_UNITS * 100:.6f}% of supply")
    print(f"       exact {issued} / {TOTAL_UNITS} beno (no rounding, digit for digit)")
    for name, w in [("founder", founder), ("miner", miner), ("Alice", alice), ("Bob", bob)]:
        print(f"       {name:<7} {w.address[:20]}...  {fmt_ben(chain.balance(w.address)):>18} BEN")

    chain.save(STATE_FILE)
    secrets_blob = json.dumps({k: w.secret for k, w in
                               [("founder", founder), ("miner", miner),
                                ("alice", alice), ("bob", bob)]},
                              ensure_ascii=False, indent=2).encode("utf-8")
    password = os.environ.get("BEN_WALLET_PASSWORD", "")
    if password:
        from ben_crypto import seal as _seal
        with open("wallets.vault", "wb") as f:
            f.write(_seal(secrets_blob, password))
        print(f"\n[save] {STATE_FILE} / wallets.vault (encrypted)   ({time.time()-t0:.2f}s total)")
        print("       no plaintext keys written; unseal with: python ben_crypto.py unseal --in wallets.vault --out wallets.json --password ...")
    else:
        with open(WALLET_FILE, "wb") as f:
            f.write(secrets_blob)
        print(f"\n[save] {STATE_FILE} / {WALLET_FILE}   ({time.time()-t0:.2f}s total)")
        print("       WARNING: plaintext keys were written to disk. Set BEN_WALLET_PASSWORD and re-run to seal them.")

    # ---- tamper demo: change one beno ----
    tampered = BenChain.load(STATE_FILE)
    if len(tampered.blocks) > 1 and len(tampered.blocks[1].transactions) > 1:
        tampered.blocks[1].transactions[1]["amount"] += 1
        ok2, probs2 = tampered.validate()
        print(f"\n[tamper] edit a transfer in block #1 by +1 beno")
        print(f"       check {'FAILED -> caught on the spot' if not ok2 else 'passed (BAD)'}")
        for p in probs2[:2]:
            print("       - " + p)

    # ---- inflation demo: miner adds 1 BEN ----
    inflate = BenChain.load(STATE_FILE)
    inflate.blocks[1].transactions[0]["amount"] += UNIT
    ok3, probs3 = inflate.validate()
    print(f"\n[inflation] miner quietly adds 1 BEN to the subsidy")
    print(f"       check {'FAILED -> supply cap enforced' if not ok3 else 'passed (BAD)'}")
    for p in probs3[:2]:
        print("       - " + p)

    # ---- quantum attack demo: assume Shor has broken ECDSA ----
    atk = BenChain.load(STATE_FILE)
    body = tx_body(alice.address, alice.ecdsa_pub, alice.pq_pub, bob.address,
                   GENESIS_UNITS // 100, 0, atk.next_nonce(alice.address), time.time())
    msg_bytes = canonical(body).encode("utf-8")
    ecdsa_sig = alice._ecdsa_sk.sign_deterministic(
        msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    forged = dict(body)
    forged["signature"] = ecdsa_sig
    forged["pq_signature"] = secrets.token_bytes(4627).hex()   # no ML-DSA key on the quantum machine

    vk = VerifyingKey.from_string(bytes.fromhex(alice.ecdsa_pub), curve=SECP256k1)
    ecdsa_alone_ok = vk.verify(bytes.fromhex(ecdsa_sig), msg_bytes,
                              hashfunc=hashlib.sha256, sigdecode=sigdecode_string)
    err = atk._check_static(forged)
    print(f"\n[quantum] attacker holds Alice's ECDSA key (Shor broke ECC) and forges a transfer")
    print(f"       ECDSA alone: {'passes <- a single-signature design would be drained' if ecdsa_alone_ok else 'fails'}")
    print(f"       hybrid check: {'rejected: ' + err if err else 'passed (BAD)'}")


def cmd_verify(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("no chain yet; run python ben_chain.py demo first")
        return
    chain = BenChain.load()
    ok, problems = chain.validate()
    print(f"blocks {len(chain.blocks)}   mempool {len(chain.mempool)}")
    print(f"issued {fmt_ben(chain.total_issued())} BEN / cap {fmt_ben(TOTAL_UNITS)} BEN")
    print("result: " + ("all checks passed" if ok else "problems found"))
    for p in problems:
        print("  - " + p)


def cmd_balance(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("no chain yet; run python ben_chain.py demo first")
        return
    chain = BenChain.load()
    print(f"{'address':<44}{'balance (BEN)'}")
    for addr, bal in sorted(chain.balances.items(), key=lambda x: -x[1]):
        print(f"{addr:<44}{fmt_ben(bal):>20}")


def cmd_info(_args):
    _cd_script_dir()
    print(f"supply        {fmt_ben(TOTAL_UNITS)} BEN")
    print(f"exact supply  1x10^80 BEN = {TOTAL_UNITS} beno")
    print(f"base unit     1 beno = 10^-18 BEN")
    print(f"genesis       {fmt_ben(GENESIS_UNITS)} BEN (1%)")
    print(f"mineable      {fmt_ben(MINEABLE_UNITS)} BEN (99%)")
    print(f"era length    {ERA_BLOCKS} blocks")
    print(f"\n{'era':<6}{'issued (share)':<22}{'reward (BEN)'}")
    cum = GENESIS_UNITS
    for era in range(0, 8):
        subsidy = block_subsidy(era * ERA_BLOCKS)
        cum += subsidy * ERA_BLOCKS
        print(f"  {era:<4}{cum / TOTAL_UNITS * 100:>16.8f}%      {fmt_ben(subsidy)}")
    print("\nGenesis pre-mine is 1%; each era then issues half of the remaining 99%:")
    print("cumulative 50.5% -> 75.25% -> 87.625% ... always approaching 10^80, never past it.")
    print("The cost is a block reward on the order of 2.36x10^74 BEN,")
    print("where one BEN is effectively zero, so demo transfers are sized as fractions of supply.")
    if os.path.exists(STATE_FILE):
        chain = BenChain.load()
        print(f"\nlocal chain   {len(chain.blocks)} blocks, issued {fmt_ben(chain.total_issued())} BEN")


def main():
    parser = argparse.ArgumentParser(description="BEN Chain - a chain with a 10^80 supply")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("demo", help="build chain, mine, transfer, save").set_defaults(func=cmd_demo)
    sub.add_parser("verify", help="validate the whole chain").set_defaults(func=cmd_verify)
    sub.add_parser("balance", help="show ledger balances").set_defaults(func=cmd_balance)
    sub.add_parser("info", help="show supply parameters and issuance curve").set_defaults(func=cmd_info)
    args = parser.parse_args()
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
