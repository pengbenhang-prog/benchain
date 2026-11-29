#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Command line entry point: demo / verify / balance / info.

Chain logic lives in ben_chain.py; this file only wires the commands up.
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
import time

from ecdsa import SECP256k1, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string

from ben_chain import (
    BenChain, Wallet, block_subsidy, canonical, fmt_ben, make_transaction, tx_body,
    DECIMALS, ERA_BLOCKS, GENESIS_UNITS, MINEABLE_UNITS, PQ_ALG, STATE_FILE,
    TOTAL_UNITS, WALLET_FILE, _cd_script_dir,
)


def cmd_demo(_args):
    _cd_script_dir()
    print("=" * 72)
    print("  BEN Chain - fixed supply 10^80")
    print("=" * 72)
    print("  supply        %s BEN" % fmt_ben(TOTAL_UNITS))
    print("  genesis       %s BEN (1%%)" % fmt_ben(GENESIS_UNITS))
    print("  mineable      %s BEN" % fmt_ben(MINEABLE_UNITS))
    print("  era 0 subsidy %s BEN per block" % fmt_ben(block_subsidy(0)))
    print("  signatures    secp256k1 ECDSA + %s (FIPS 204 level 5)" % PQ_ALG)

    founder, miner, alice, bob = Wallet(), Wallet(), Wallet(), Wallet()
    print("\n[wallet] founder %s" % founder.address)

    chain = BenChain()
    t0 = time.time()
    g = chain.init_genesis(founder)
    print("[genesis] block #0 hash %s" % g.hash)

    plan = [(miner, GENESIS_UNITS // 20), (alice, GENESIS_UNITS // 10), (bob, GENESIS_UNITS // 20)]
    for i, (who, amt) in enumerate(plan):
        tx = make_transaction(founder, who.address, amt, 0, i)
        ok, info = chain.submit(tx)
        print("[tx] founder -> %s  %s BEN  %s" % (who.address[3:19], fmt_ben(amt), "ok" if ok else info))

    b1 = chain.mine_block(miner)
    print("\n[mine] block #%d difficulty %d nonce %d %.2fs txs %d" % (
        b1.index, b1.difficulty, b1.nonce, getattr(b1, "mine_time", 0), len(b1.transactions)))
    print("       subsidy %s BEN" % fmt_ben(b1.transactions[0]["subsidy"]))
    print("       hash %s" % b1.hash)

    amount = GENESIS_UNITS // 1000
    tx = make_transaction(alice, bob.address, amount, 0, 0)
    chain.submit(tx)
    b2 = chain.mine_block(miner)
    print("\n[mine] block #%d nonce %d %.2fs" % (b2.index, b2.nonce, getattr(b2, "mine_time", 0)))
    print("       Alice -> Bob %s BEN" % fmt_ben(amount))

    ok, problems = chain.validate()
    issued = chain.total_issued()
    print("\n[verify] %s  %s" % ("passed" if ok else "FAILED", problems or ""))
    print("[ledger] issued %s BEN = %d / %d units" % (fmt_ben(issued), issued, TOTAL_UNITS))
    for name, w in [("founder", founder), ("miner", miner), ("alice", alice), ("bob", bob)]:
        bal = fmt_ben(chain.balance(w.address))
        print("       %-8s %s %s BEN" % (name, w.address[:20], bal))

    chain.save(STATE_FILE)
    blob = json.dumps({k: w.secret for k, w in
                       [("founder", founder), ("miner", miner), ("alice", alice), ("bob", bob)]},
                      ensure_ascii=False, indent=2).encode("utf-8")
    password = os.environ.get("BEN_WALLET_PASSWORD", "")
    if password:
        from ben_crypto import seal as _seal
        with open("wallets.vault", "wb") as f:
            f.write(_seal(blob, password))
        print("\n[save] %s / wallets.vault (encrypted)  %.2fs" % (STATE_FILE, time.time() - t0))
    else:
        with open(WALLET_FILE, "wb") as f:
            f.write(blob)
        print("\n[save] %s / %s  %.2fs" % (STATE_FILE, WALLET_FILE, time.time() - t0))
        print("       plaintext keys on disk; set BEN_WALLET_PASSWORD to encrypt them")

    tampered = BenChain.load(STATE_FILE)
    if len(tampered.blocks) > 1 and len(tampered.blocks[1].transactions) > 1:
        tampered.blocks[1].transactions[1]["amount"] += 1
        ok2, probs2 = tampered.validate()
        print("\n[tamper] +1 unit on block #1 transfer -> verification %s" % ("failed" if not ok2 else "passed"))
        for p in probs2[:2]:
            print("       - " + p)

    inflate = BenChain.load(STATE_FILE)
    inflate.blocks[1].transactions[0]["amount"] += 10 ** DECIMALS
    ok3, probs3 = inflate.validate()
    print("[inflate] miner adds 1 BEN to the coinbase -> verification %s" % ("failed" if not ok3 else "passed"))
    for p in probs3[:2]:
        print("       - " + p)

    atk = BenChain.load(STATE_FILE)
    body = tx_body(alice.address, alice.ecdsa_pub, alice.pq_pub, bob.address,
                   GENESIS_UNITS // 100, 0, atk.next_nonce(alice.address), time.time())
    msg_bytes = canonical(body).encode("utf-8")
    ecdsa_sig = alice._ecdsa_sk.sign_deterministic(
        msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    forged = dict(body)
    forged["signature"] = ecdsa_sig
    forged["pq_signature"] = secrets.token_bytes(4627).hex()

    vk = VerifyingKey.from_string(bytes.fromhex(alice.ecdsa_pub), curve=SECP256k1)
    ecdsa_alone = vk.verify(bytes.fromhex(ecdsa_sig), msg_bytes,
                            hashfunc=hashlib.sha256, sigdecode=sigdecode_string)
    err = atk._check_static(forged)
    print("\n[quantum] attacker has Alice's ECDSA key, forges a transfer")
    print("       ECDSA alone      %s" % ("passes" if ecdsa_alone else "fails"))
    print("       dual signatures  %s" % (("rejected: " + err) if err else "ACCEPTED"))


def cmd_verify(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("no chain yet, run: python ben_cli.py demo")
        return
    chain = BenChain.load()
    ok, problems = chain.validate()
    print("blocks %d   mempool %d" % (len(chain.blocks), len(chain.mempool)))
    print("issued %s BEN / cap %s BEN" % (fmt_ben(chain.total_issued()), fmt_ben(TOTAL_UNITS)))
    print("verification: " + ("passed" if ok else "FAILED"))
    for p in problems:
        print("  - " + p)


def cmd_balance(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("no chain yet, run: python ben_cli.py demo")
        return
    chain = BenChain.load()
    print("%-44s%s" % ("address", "balance (BEN)"))
    for addr, bal in sorted(chain.balances.items(), key=lambda x: -x[1]):
        print("%-44s%20s" % (addr, fmt_ben(bal)))


def cmd_info(_args):
    _cd_script_dir()
    print("supply        %s BEN" % fmt_ben(TOTAL_UNITS))
    print("supply exact  1e80 BEN = %d units" % TOTAL_UNITS)
    print("smallest unit 1 unit = 1e-18 BEN")
    print("genesis       %s BEN (1%%)" % fmt_ben(GENESIS_UNITS))
    print("mineable      %s BEN (99%%)" % fmt_ben(MINEABLE_UNITS))
    print("era length    %d blocks" % ERA_BLOCKS)
    print("\n%-6s%-22s%s" % ("era", "issued (% of cap)", "subsidy per block (BEN)"))
    cum = GENESIS_UNITS
    for era in range(0, 8):
        subsidy = block_subsidy(era * ERA_BLOCKS)
        cum += subsidy * ERA_BLOCKS
        print("  %-4d%16.8f%%      %s" % (era, cum / TOTAL_UNITS * 100, fmt_ben(subsidy)))
    print("\nissuance approaches 1e80 asymptotically and never exceeds it.")
    if os.path.exists(STATE_FILE):
        chain = BenChain.load()
        print("local chain   %d blocks, issued %s BEN" % (len(chain.blocks), fmt_ben(chain.total_issued())))


def main():
    parser = argparse.ArgumentParser(description="BEN Chain - fixed supply 10^80")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("demo", help="build chain, mine, transfer, attack demos").set_defaults(func=cmd_demo)
    sub.add_parser("verify", help="verify the chain from scratch").set_defaults(func=cmd_verify)
    sub.add_parser("balance", help="print ledger balances").set_defaults(func=cmd_balance)
    sub.add_parser("info", help="supply parameters and emission curve").set_defaults(func=cmd_info)
    args = parser.parse_args()
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
