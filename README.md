# BEN

**Assume the math is already dead.** Assume RSA-2048 is broken. Assume secp256k1 is broken. Assume P=NP has been proven and every signature scheme on earth is forgeable by a machine that never sleeps. BEN is the chain written for that morning.

Bitcoin's shape, Bitcoin's supply discipline (10^80 BEN, integer-only accounting at 10^-18 BEN per unit), Bitcoin's proof of work — plus a second lock, and an answer for the day when locks stop working.

This is a reference implementation for reading and local experimentation. It is not audited, it has no peer-to-peer network, and it is not connected to any market.

---

## The premise: nothing on this chain is assumed to survive

Most chains are built on a bet: that discrete logarithms stay hard, that hash functions stay one-way, that searching a keyspace stays expensive. BEN takes the opposite bet and plans for the day the bet is lost.

| The break | What it does to a classic chain | What BEN does |
|---|---|---|
| RSA-2048 falls | Certificate chains and legacy signatures collapse | BEN never uses RSA. Not in addresses, not in signatures, not in the keystore |
| secp256k1 falls to Shor | ECDSA addresses drain in public, one by one | Every transaction also carries ML-DSA-87 (FIPS 204, level 5). Both must verify. Breaking one lock is not enough |
| P=NP is proven and made practical | Every signature scheme becomes forgeable; proof of work becomes free | The chain stops trusting math. `FREEZE.lock` halts signed transfers on the spot, blocks keep recording subsidy only, and value moves to an offline custody layer |
| A machine with unlimited compute appears | Difficulty means nothing; nothing stops it from rewriting history | Compute can forge signatures. It cannot conjure atoms, and it cannot walk into five rooms in five cities |

---

## Four answers, in the order they matter

**1. Two locks, not one.** Every transaction is signed twice: secp256k1 ECDSA and ML-DSA-87. Verification requires both. A quantum machine breaks the first and gets nowhere on the second; a classic machine breaks neither. The cost is bytes — an ML-DSA-87 signature is 4627 bytes, about 70 times an ECDSA signature. That is the whole price of not being the softest target in the room.

**2. When signatures stop meaning anything, stop using signatures.** If P=NP lands, no signature on any chain is worth the paper it is printed on. So the design has a switch: `FREEZE.lock` exists, and while it exists the chain accepts no signed transfers at all. Blocks keep being produced so the ledger stays continuous and auditable, but nothing moves on a signature alone. A frozen chain is not a dead chain; it is a chain that has stopped pretending.

**3. Move the trust anchor out of mathematics and into physics.** The offline layer is deliberately primitive: 3-of-5 Shamir shares over GF(256), printed on paper and steel, one-time pads for messages that must never be reconstructed by a machine, bearer certificates with double-entry accounting, two-person release, and redemption that happens in a room with people in it. An attacker with infinite compute still has to locate five shards, in five places, held by five people who were told what they were guarding. Mathematics gives you one wall; geography gives you another.

**4. A hard cap that a god machine cannot mint past.** The supply is 10^80 BEN, written as 10^98 indivisible units, stored as integers, never as floats. `verify` does not trust the stored balances: it replays every block from genesis and rejects a single unit created outside the emission schedule. Compute buys you speed. It does not buy you the right to invent atoms.

---

## The line this repo is built around

> Algorithms expire. Custody doesn't.

If every primitive above falls tomorrow, the chain does not become correct — it becomes *readable*, *freezable*, and *evacuable*, which is more than most of the internet can say.

And the honest half: none of this is a guarantee. There is no proof of safety here, only layers. If an attacker holds your keys, your shards, and the people who guard them, no chain on earth helps you. BEN is an argument about where to put the trust when the math runs out — not a promise that the math never will.

---

## What is here

- Block structure, Merkle root, hash chain, proof of work with difficulty retargeting
- A ledger with balances and per-account nonces, rebuilt independently from the chain during verification (the stored balances are not trusted)
- Double signatures: every transaction carries an ECDSA signature (secp256k1) and an ML-DSA-87 signature (FIPS 204, level 5). Both must verify.
- An encrypted keystore: Argon2id KDF, AES-256-GCM or ChaCha20-Poly1305 payload
- A freeze switch, an offline vault path, and bearer-certificate redemption on paper
- Emission schedule: 210000 blocks per era, each era paying out half of what is left of the mineable portion

## What is not here

- No P2P layer, no peer discovery, no block propagation
- No fork choice or reorg handling; blocks are produced by one local process
- No transaction fee market, no mempool eviction policy beyond a per-block count cap
- No audit. Do not use this to hold anything of value

## Running it

```bash
python -m pip install ecdsa dilithium-py cryptography argon2-cffi

python ben_cli.py demo        # build a chain, mine, transfer, run the attack demos
python ben_cli.py verify      # verify the whole chain from scratch
python ben_cli.py info        # supply parameters and emission curve
python ben_crypto.py selftest # dual signature and keystore self-test
```

## Design notes

**Integer accounting.** 2^53 is the last integer a double can represent exactly; the supply is 10^98 units. Every amount is a Python int, and float inputs are rejected rather than silently truncated.

**Emission.** `block_subsidy(h)` pays `mineable / (2^(era+1)) / 210000` per block, where `era = h // 210000`. Cumulative issuance approaches but never reaches the cap: 50.5%, 75.25%, 87.625% ...

**Dual signatures.** ECDSA alone is broken by Shor's algorithm; ML-DSA alone is a 2024 standard with less field time. Verifying both means an attacker has to break both.

**Difficulty.** Retargeting adjusts the number of leading zeros, clamped to 2-6. That granularity is coarse on purpose; it keeps local experiments short.

## Known weaknesses

- The proof-of-work check is `hash.startswith("0" * difficulty)`. Fine for demonstration, useless as a real target.
- `Block.mine()` loops in pure Python with no early exit and no nonce space management beyond a 2^31 cap.
- Signature verification is not constant time, so timing side channels exist in principle.
- The whole chain lives in one JSON file, rewritten in full on every block.

## License

MIT. See LICENSE.
