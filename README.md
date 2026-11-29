# BEN

![THREAT LEVEL](https://img.shields.io/badge/THREAT_LEVEL-BLACK-000000?style=for-the-badge)
![POST-CRYPTOGRAPHY](https://img.shields.io/badge/POST--CRYPTOGRAPHY-ASSUMED-8B0000?style=for-the-badge)
![SUPPLY](https://img.shields.io/badge/SUPPLY-10%5E98_UNITS-C9A227?style=for-the-badge)
![SIGNATURES](https://img.shields.io/badge/SIGNATURES-ECDSA_%2B_ML--DSA--87-2F6F4E?style=for-the-badge)
![LICENSE](https://img.shields.io/badge/LICENSE-MIT-3B82F6?style=for-the-badge)

### The chain that assumes cryptography is already dead.

RSA-2048: broken. secp256k1: broken. P=NP: proven, and the proof compiles.

Every other chain in the world is a bet on a theorem. BEN refuses to place it.

Bitcoin's shape, Bitcoin's supply discipline — 10^80 BEN, integer-only accounting at 10^-18 BEN per unit, proof of work, hash chain, Merkle root — plus a second lock, a kill switch, and a plan for the day the locks are theoretical.

Reference implementation for reading and local experimentation. No network, no market, no promises.

---

## The other doors

RSA and ECDSA are two doors. The building has eleven, and every one of them opens into the same room.

| The breakthrough | What it takes down | What BEN does about it |
|---|---|---|
| **A cryptographically relevant quantum computer** (fault-tolerant, thousands of logical qubits) | Shor kills every discrete-log and factoring scheme at once: secp256k1, Ed25519, RSA, finite-field DH, pairing-based BLS | ECDSA is load-bearing only for compatibility; ML-DSA-87 carries the transaction |
| **A lattice reduction breakthrough** — sieving or algebraic, good enough to solve ML-DSA's module-LWE instances | The post-quantum layer itself. This is the one that would actually hurt | Nothing mathematical is left. The freeze switch, the offline vault, 3-of-5 shards |
| **Grover at scale, or any quadratic speedup that is actually buildable** | Not "AES falls" — AES-256 keeps 128 bits. But every 128-bit symmetric assumption halves overnight, and margin becomes the whole argument | Keystore uses 256-bit derived keys on purpose; margin is the design |
| **SHA-256 preimage or collision** | The hash chain, the Merkle root, addresses, commitments, proof of work, and every "hash-locked" contract in the world | The freeze switch exists for exactly this. A hash break is not a key theft; it is the ledger losing its notary |
| **A practical P=NP construction, not a paper** | Everything at the primitive layer, including the hash functions and the search space behind proof of work | Same answer: stop trusting signatures, move value to custody that was never a primitive |
| **Faster number-field sieve / special-NFS / index-calculus advances** | 1024-bit today, 2048-bit sooner than the schedules say. "Years of margin" is a guess dressed as a plan | BEN's margin is not a modulus size. It is a second algorithm family and a physical layer |
| **A break in the zero-knowledge stack** — SNARK soundness assumptions, trusted setups, Fiat-Shamir instantiation errors | Every rollup, every privacy pool, every "verify without revealing" claim | BEN does not use ZK for custody. Fewer assumptions, fewer doors |
| **Threshold and MPC failures** — share reconstruction leaks, malicious dealers, faulty refresh | The 3-of-5 vault, and every "distributed" custody product built the same way | Double-entry bearer certificates, two-person release, redemption in a room — redundancy that does not share a single point of failure |
| **Side channels that become practical** — timing, power, EM, Rowhammer, fault injection, speculative execution | Not the mathematics. The implementation. Keys walk out the window while the proof stays valid | Constant-time discipline, offline signing, air gaps. Assume the machine is hostile |
| **Randomness failures** — weak entropy, VM snapshot rollback, cloned HSMs, a backdoored or compromised RNG | Every key ever generated on that source, retroactively | Offline entropy, paper shards. The recovery path does not depend on a PRNG behaving |
| **Supply-chain compromise** — poisoned dependencies, a compromised compiler, a backdoored hardware RNG or HSM firmware | The code you audited, the binary you ran, the chip you trusted | Minimise dependencies, read what you ship, keep the custody layer off the network |
| **Trust-anchor collapses that are not mathematics at all** — CA compromise, DNSSEC failure, BGP hijack, registrar seizure | TLS, certificate chains, "secure" downloads, exchange APIs | BEN's fallback is not a certificate. It is five pieces of metal in five rooms |
| **Coercion, insider access, legal seizure, a custodian who decides to be someone else** | Everything, regardless of key length | This is the threat no algorithm addresses, and the README will not pretend otherwise |

The pattern is boring on purpose: every row reduces to the same two questions — *does this break the primitive, or does it break the custodian?* BEN answers the first with a second lock and a switch, and the second with geography.

**The one that would actually end it.** A real lattice break against ML-DSA. Not a quantum machine, not P=NP — a mathematics paper that makes module-LWE easy. That takes both locks down in the same afternoon, and there is no third algorithm waiting behind them. What is left is the part that never depended on a paper being wrong: shards, paper, steel, people, and the decision to freeze before the market decides for you.

---

## No single point of failure — the argument, written out

A security claim that cannot be checked is marketing. So here is the claim, in the only form worth writing down, followed by where in the code it is enforced.

> **Claim.** For any *single* break in the list above — one algorithm family, one primitive, one certificate chain, one custodian, one machine — value held under this chain cannot be moved by that break alone.

The claim has four legs. Each is structural, each is testable, none of them is a promise about the future:

**Leg 1 — a spend needs both locks, and the code has no way to skip one.**
A transaction type-checks only if `pubkey`, `pq_pubkey`, `signature` and `pq_signature` are all present, all well-formed, and `Wallet.verify` returns true for *both* layers. There is no single-signature path, no "compatibility mode", no flag that turns the post-quantum check off. Break ECDSA and the node still refuses the transaction; break ML-DSA and it refuses it too. One broken primitive produces exactly zero spendable outputs on this ledger. That is not a policy, it is a control-flow fact.

**Leg 2 — issuance is an invariant, not a rule someone follows.**
`verify` ignores the stored balances completely and replays genesis forward. Every coinbase must equal `block_subsidy(i) + fees_in_block`; every transfer must verify both signatures and be nonce-ordered against replay state; the total must stay under 10^98 units. A single unit minted outside the schedule fails the check, and the check is the only thing anyone has to trust. Compute buys speed; it does not buy the right to add a zero to the supply.

**Leg 3 — the freeze requires no secret at all.**
`FREEZE.lock` is a file's existence, not a signature. It cannot be forged, guessed, or derived, because there is nothing to derive. While it exists, signed transfers are refused at `submit` and the mempool is emptied at block production. An adversary holding every private key on the network still gets a chain that accepts nothing. The only way past this leg is physical access to the operator's machine — which is the next leg's problem, not the cryptography's.

**Leg 4 — custody is split where no single compromise reaches it.**
3-of-5 Shamir shares over GF(256), stored apart, opened by two people, redeemed against a double-entry paper ledger. Any one shard, any one room, any one custodian is insufficient by construction — the threshold is the argument. An attacker with unlimited compute and zero geography gets nowhere, because geography was never a computation.

### What the claim covers, and where it stops

It covers **single-point failures**: one algorithm, one standard, one vendor, one insider, one machine, one certificate authority.

It does **not** cover the simultaneous case. A lattice break that lands in the same week as a hash break, with the shards already compromised, is not a scenario this design answers — and no design on earth does. It also does not cover implementation bugs (see *Known weaknesses*), a hostile operator, or a custodian who chooses to become an attacker. Those are not cryptographic problems; calling them "unbreakable" would be the same lie in a nicer font.

So the honest sentence is sharper than the dishonest one:

> **Break one thing and nothing happens. Break everything at once and no chain in the world is still standing — including this one.**

That is not modesty. It is arithmetic. Every security property in this repository is a *redundancy* property, and redundancy is only ever as strong as the assumption that failures are not perfectly correlated. The day they are correlated, the answer stops being a curve and becomes a room with people in it.

---

## Ninety minutes, layer by layer

How a Bitcoin-shaped ledger actually fails, in order. This is structural reasoning, not a simulation: each step follows from where key material lives in the data model.

**T+00:00 — the primitive.**
A public key becomes a private key. What matters then is not how strong the signature is, but **which outputs already show their key material without being spent**. Three classes do, by design:

- `P2PK` outputs (2009-2010 era) embed the full public key in the output script. The oldest, largest dormant piles are in this class.
- Taproot outputs commit to an x-only output key directly in the `scriptPubKey`. Every taproot UTXO is exposed from the moment it is created, spent or not.
- Any address that has ever been spent from reveals its public key in the input. Reuse is exposed forever, retroactively.

So the first wave is not "someone guesses keys". It is a list of known outpoints with known keys attached, and it includes the coins everyone assumed were untouchable.

**T+03:00 — the sweep.**
No exploit is needed. A script reads the UTXO set, derives keys, builds ordinary transactions and broadcasts them. They are valid under every rule the network enforces: correct script, correct signature, correct fee. Nodes have nothing to reject. The only anomaly is volume.

**T+12:00 — the mempool.**
Thousands of valid-looking spends arrive in one block interval. Blocks fill to the byte. Fee estimation goes vertical because the estimator is watching demand, not attack. Replace-by-fee churn turns the mempool into a queue nobody can price. Every node forwards it all, correctly.

**T+30:00 — the blocks.**
Confirmations stop meaning settlement. With work no longer scarce, history is rewriteable: an attacker can mine an alternative branch from any height and present a longer one. Honest nodes follow the most work, as they were designed to. "Six confirmations" becomes a rumour with a number attached. Exchanges begin freezing deposits automatically — not because they understand the failure, but because their risk engine does.

**T+60:00 — the second layer.**
Lightning is two signatures and a hash preimage away from the same fall. Channels are 2-of-2 multisig with revocation secrets; HTLCs are guarded by hash locks. Break ECDSA and a counterparty can force-close with a forged state. Break the hash and preimages become computable, so HTLCs can be claimed without routing. Watchtowers are signature-based, so they see nothing wrong. The layer advertised as "instant" inherits both failures and adds a new one: it settles instantly.

**T+90:00 — the edges.**
Everything that speaks TLS through an RSA certificate chain is now readable and forgeable in transit. Exchange deposit addresses, withdrawal queues, proof-of-reserves attestations signed with the same broken primitives — all of it becomes paperwork. The ledger did not fail at the edges; the edges were always the soft part, and now they are the only part left to attack.

**And the part nobody wants to write down.**
If P=NP is real, the hash functions go too: preimages become computable, commitments stop committing, and the chain-of-hashes that makes a ledger a ledger stops being one-way. At that point **no ledger on earth survives at the primitive layer** — not this one, not the other one. What survives is what was never a primitive: who holds what, where, and with whom.

That is the whole thesis. The ninety minutes above are not a prediction of a market event. They are the reason the code in this repository has a freeze switch, an offline vault, and a supply that arithmetic cannot inflate.

---

## The situation, on a timeline

| Hour | What happens |
|---|---|
| 00:00 | A 2048-bit modulus falls to a machine that was supposed to be a decade away. Certificate chains built on RSA go quiet first. |
| 00:20 | secp256k1 follows. Addresses whose public keys were ever published become spendable by anyone who looked. |
| 01:00 | Someone publishes a practical P=NP construction. Not a paper — code. It runs. Signatures stop being proof, and mining stops being work. |
| 01:30 | Every chain whose security is "a hard problem" is secured by a problem that is no longer hard. The market finds out before the developers do. |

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
| P=NP proven and practical | Every signature forgeable, mining free, hashes invertible | Signatures switched off, custody layer takes over |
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
