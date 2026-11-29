# BEN

### The chain that assumes cryptography is already dead.

RSA-2048: broken. secp256k1: broken. P=NP: proven, and the proof compiles.

Every other chain in the world is a bet on a theorem. BEN refuses to place it.

Bitcoin's shape, Bitcoin's supply discipline — 10^80 BEN, integer-only accounting at 10^-18 BEN per unit, proof of work, hash chain, Merkle root — plus a second lock, a kill switch, and a plan for the day the locks are theoretical.

Reference implementation for reading and local experimentation. No network, no market, no promises.

---

## The situation, on a timeline

| Hour | What happens |
|---|---|
| 00:00 | A 2048-bit modulus falls to a machine that was supposed to be a decade away. Certificate chains built on RSA go quiet first. |
| 00:20 | secp256k1 follows. Addresses whose public keys were ever published become spendable by anyone who looked. In Bitcoin's ledger, that is measured in millions of coins. |
| 01:00 | Someone publishes a practical P=NP construction. Not a paper — code. It runs. Signatures stop being proof of anything, and mining stops being work. |
| 01:30 | Every chain whose security is "a hard problem" is now secured by a problem that is no longer hard. The market finds out before the developers do. |

---

## The bet every other chain made

Strip the marketing off any cryptocurrency and one sentence is left:

> *Breaking this costs more than the thing it protects.*

That sentence has three load-bearing words — **costs**, **more**, and **protects** — and all three are assumptions about mathematics and hardware. Change the mathematics and the sentence becomes a wish.

BEN starts from the wish being false. Not "probably false someday" — false now, on paper, in the threat model, as the baseline the code is written against.

---

## Four refusals

**1. It refuses to trust one lock.**
Every transaction is signed twice: secp256k1 ECDSA and ML-DSA-87 (FIPS 204, level 5). Verification demands both. A quantum machine breaks the first and gets nowhere on the second. A classical machine breaks neither. The price is 4627 bytes per post-quantum signature, roughly seventy ECDSA signatures' worth. That is what it costs not to be the softest target in the room.

**2. It refuses to pretend a signature is still a signature.**
If P=NP lands, no signature on any chain is worth the paper it is printed on. So the design carries a switch. `FREEZE.lock` exists, and while it exists the chain accepts no signed transfers — none. Blocks keep coming so the ledger stays continuous and auditable, but value does not move on a signature alone. A frozen chain is not a dead chain. It is a chain that stopped lying to itself.

**3. It refuses to keep the trust anchor inside mathematics.**
The offline layer is primitive on purpose: 3-of-5 Shamir shares over GF(256), printed on paper and struck into steel, one-time pads for messages a machine must never be able to reconstruct, bearer certificates with double-entry accounting, two-person release, redemption that happens in a room with people in it. Infinite compute still has to find five shards, in five places, held by five people who were told what they were guarding.

Mathematics gives you one wall. Geography gives you another. BEN uses both.

**4. It refuses to let compute mint atoms.**
Supply is 10^80 BEN — 10^98 indivisible units — stored as integers, never as floats, because 2^53 is where a double stops being able to count and the supply is thirty orders of magnitude past it. `verify` trusts nothing it is told: it replays genesis forward and rejects a single unit created outside the emission schedule. Compute buys speed. It does not buy the right to invent matter.

---

## What actually breaks, and what does not

| The break | Classic chain | BEN |
|---|---|---|
| RSA-2048 falls | Certificate chains and legacy trust collapse | BEN never uses RSA — not in addresses, not in signatures, not in the keystore |
| secp256k1 falls | ECDSA addresses drain in public, one by one | The second signature is still standing |
| P=NP proven and practical | Every signature forgeable, mining free | Signatures switched off, custody layer takes over |
| A machine with unlimited compute | Difficulty is decoration; history rewritable | Compute can forge signatures. It cannot conjure atoms, and it cannot walk into five rooms |
| Nation-state adversary with all of the above | Nothing left to defend with | Still has to physically take the shards, and the people holding them |

---

## The line this repo is built around

> Algorithms expire. Custody doesn't.

If every primitive above falls tomorrow, BEN does not become *correct*. It becomes **readable**, **freezable**, and **evacuable** — three things most of the internet cannot claim on a good day, let alone on that one.

---

## The fine print, since someone will ask

This is an argument about where to put trust when the mathematics runs out. It is not a proof that the mathematics never will, and nothing here is a security guarantee. There is no audit, no bug bounty, no third-party review. If an attacker holds your keys, your shards and the people who guard them, no chain on earth helps you. The repository sells nothing, issues nothing, and values nothing. Read the code before you believe a word of the README — that is the whole point of shipping code with a README.

---

## What is here

- Block structure, Merkle root, hash chain, proof of work with difficulty retargeting
- A ledger with balances and per-account nonces, rebuilt independently from the chain during verification (stored balances are not trusted)
- Double signatures: ECDSA (secp256k1) + ML-DSA-87 (FIPS 204, level 5), both required
- Encrypted keystore: Argon2id KDF, AES-256-GCM or ChaCha20-Poly1305 payload
- Freeze switch, offline vault path, paper bearer-certificate redemption
- Emission: 210000 blocks per era, each era paying half of what remains of the mineable portion

## What is not here

- No P2P layer, no peer discovery, no block propagation
- No fork choice or reorg handling; blocks are produced by one local process
- No fee market, no mempool eviction policy beyond a per-block count cap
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

**Difficulty.** Retargeting adjusts the number of leading zeros, clamped to 2-6. Coarse on purpose; it keeps local experiments short.

## Known weaknesses

- The proof-of-work check is `hash.startswith("0" * difficulty)`. Fine for demonstration, useless as a real target.
- `Block.mine()` loops in pure Python with no early exit and no nonce space management beyond a 2^31 cap.
- Signature verification is not constant time, so timing side channels exist in principle.
- The whole chain lives in one JSON file, rewritten in full on every block.

## License

MIT. See LICENSE.
