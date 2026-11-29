#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Anchor BEN chain blocks to a public chain.

This module does not broadcast anything and holds no keys. It only turns a
block into the exact bytes a public chain would carry, writes the transaction
that would publish them, and can re-check that the payload matches the local
chain later.

Two carriers are supported:

  bitcoin  OP_RETURN output, script hex ready for createrawtransaction
  evm      transaction calldata, hex ready for eth_sendTransaction

Usage:
    python ben_anchor.py make            anchor the newest block
    python ben_anchor.py make --index 28
    python ben_anchor.py verify <anchor.json>
    python ben_anchor.py list

Anchors are appended to anchors.jsonl in the project root.
"""

from __future__ import annotations

import argparse
import json
import os
import time

from ben_chain import BenChain

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_FILE = os.path.join(HERE, "ben_chain.json")
ANCHOR_LOG = os.path.join(HERE, "anchors.jsonl")

# 80 bytes is the practical limit for one OP_RETURN output.
PAYLOAD_PREFIX = "BEN1"
HASH_CHARS = 32      # block hash prefix carried on chain
MERKLE_CHARS = 16    # merkle root prefix carried on chain


def payload_text(block) -> str:
    return "%s|%d|%s|%s" % (
        PAYLOAD_PREFIX,
        block.index,
        block.hash[:HASH_CHARS],
        block.merkle_root()[:MERKLE_CHARS],
    )


def payload_bytes(block) -> bytes:
    return payload_text(block).encode("ascii")


def op_return_script(data: bytes) -> str:
    """OP_RETURN (0x6a) + push length + data."""
    if len(data) > 80:
        raise ValueError("payload is %d bytes, OP_RETURN holds 80" % len(data))
    return "6a%02x%s" % (len(data), data.hex())


def evm_calldata(data: bytes) -> str:
    return "0x" + data.hex()


def anchor_record(chain: BenChain, index: int) -> dict:
    block = chain.blocks[index]
    data = payload_bytes(block)
    return {
        "carrier": "bitcoin",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "height": block.index,
        "block_hash": block.hash,
        "merkle_root": block.merkle_root(),
        "payload_text": payload_text(block),
        "payload_bytes": len(data),
        "op_return_script": op_return_script(data),
        "evm_calldata": evm_calldata(data),
        "broadcast": False,
        "note": "Local record only. Nothing was sent to any network.",
    }


def write_anchor(chain: BenChain, index: int) -> dict:
    rec = anchor_record(chain, index)
    rows = read_anchors()
    if rows and rows[-1]["height"] == rec["height"] and rows[-1]["block_hash"] == rec["block_hash"]:
        return rows[-1]
    with open(ANCHOR_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def load_chain() -> BenChain:
    return BenChain.load(CHAIN_FILE)


def verify(anchor: dict, chain: BenChain) -> tuple[bool, str]:
    idx = int(anchor["height"])
    if idx >= len(chain.blocks):
        return False, "chain only has %d blocks" % len(chain.blocks)
    block = chain.blocks[idx]
    if block.hash != anchor["block_hash"]:
        return False, "block hash changed since the anchor was made"
    if block.merkle_root() != anchor["merkle_root"]:
        return False, "merkle root changed since the anchor was made"
    if payload_text(block) != anchor["payload_text"]:
        return False, "payload no longer reproduces"
    return True, "ok: block %d still matches the anchored payload" % idx


def read_anchors() -> list:
    if not os.path.exists(ANCHOR_LOG):
        return []
    rows = []
    with open(ANCHOR_LOG, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Anchor BEN blocks to a public chain")
    sub = ap.add_subparsers(dest="cmd")

    mk = sub.add_parser("make", help="build an anchor for one block")
    mk.add_argument("--index", type=int, default=None, help="block index, default newest")
    mk.add_argument("--out", default=None, help="write this record to a JSON file")

    vf = sub.add_parser("verify", help="re-check an anchor file against the chain")
    vf.add_argument("file")

    sub.add_parser("list", help="show anchors written so far")

    args = ap.parse_args(argv)
    chain = load_chain()

    if args.cmd == "make":
        idx = len(chain.blocks) - 1 if args.index is None else args.index
        if idx >= len(chain.blocks) or idx < 0:
            print("no block %d; chain height is %d" % (idx, len(chain.blocks)))
            return 1
        rec = write_anchor(chain, idx)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(rec, f, ensure_ascii=False, indent=2)
        print("anchored block %d" % rec["height"])
        print("  payload   %s" % rec["payload_text"])
        print("  OP_RETURN %s" % rec["op_return_script"])
        print("  calldata  %s" % rec["evm_calldata"])
        print("  saved to  %s" % ANCHOR_LOG)
        print("\nPublish it yourself with, for example:")
        print("  bitcoin-cli createrawtransaction '[]' '[{\"data\":\"%s\"}]'" % rec["op_return_script"])
        return 0

    if args.cmd == "verify":
        with open(args.file, encoding="utf-8") as f:
            rec = json.load(f)
        ok, msg = verify(rec, chain)
        print(("OK   " if ok else "FAIL ") + msg)
        return 0 if ok else 2

    if args.cmd == "list":
        rows = read_anchors()
        if not rows:
            print("no anchors yet")
            return 0
        for r in rows[-20:]:
            print("#%-5d %s  %s" % (r["height"], r["created_at"], r["payload_text"]))
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
