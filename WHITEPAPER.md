# BEN — A Post-Quantum Ledger with a Physical Settlement Backstop

**Technical Whitepaper · Version 2.0 · 2026**

Single-developer local reference implementation.

> This document is a technical description. It is not an offering document, not investment advice, and not a promise of any return. BEN has no network layer, no second node, no liquidity, and no price. It is not a running currency.

---

## Abstract

BEN reuses the four load-bearing parts of Bitcoin — a hash chain, Merkle roots, proof of work, and a monotonically decreasing issuance curve — and changes three things on top of them.

**First, the cryptographic layer is stacked rather than replaced.** Every transaction must satisfy both an elliptic-curve signature (ECDSA on secp256k1) and a post-quantum lattice signature (ML-DSA-87, FIPS 204, level 5). Verification is a conjunction. The point is not to make signatures stronger. It is to make failure slower.

**Second, migration is designed in from genesis.** Signature suites are swappable, addresses carry a version prefix, and a migration requires a dual proof: authorisation under the old key and possession under the new one. When an algorithm falls, the ledger does not have to be rebuilt around the assets.

**Third, final ownership is handed to physics.** When every computationally hard assumption is gone, nothing on the ledger constrains anyone, because anyone can produce a history that validates. The settlement layer therefore reuses no chain signature: value is stored as offline bearer instruments, a 3-of-5 Shamir split of a master key, and a one-time pad.

This document also states what BEN does not do. As of writing it is a single-process chain, and the proof of work at fixed difficulty 4 provides tamper *detection*, not tamper *infeasibility*.

---

## 1. What Bitcoin settled, and what it left open

In 2008 Bitcoin answered a question that had been open for decades: how two strangers exchange value without a trusted third party. The answer was an ordered history secured by work, an ownership record bound to keys, and a rule set any participant can check without asking permission.

That design has held for sixteen years. It also left two problems that were not problems in 2008, because the adversaries that would expose them did not exist yet.

### 1.1 The key may be copied by a machine that does not exist yet

Bitcoin signs with ECDSA on secp256k1, resting on the hardness of the elliptic-curve discrete logarithm. Shor showed in 1994 that this problem falls to a quantum computer in polynomial time. Whether a fault-tolerant machine arrives in five years or thirty is a scheduling question; whether the signature survives it is not.

### 1.2 The doors into the chain use the same mathematics

A ledger is only as reachable as the paths to it. Wallet downloads, exchange APIs, TLS certificates, firmware updates — all rest on RSA or elliptic curves. If the underlying mathematics weakens, an attacker does not need the chain; forging the update channel is cheaper.

### 1.3 What this does not mean

None of the above is a prediction that Bitcoin goes to zero. It is a statement about design: a ledger that cannot migrate has only one defence, that the attack never comes. Industry migration is slow by nature — the deprecation of quantum-vulnerable algorithms is scheduled for 2030, disallowance for 2035.

BEN starts from the other end. If migration is inevitable, why not build the migration path into genesis?

---

## 2. System overview

| Layer | Core components | Question answered |
|---|---|---|
| Ledger | Block headers, Merkle root, hash chain, PoW, balance table, nonce | Who owns what; has history changed |
| Cryptography | ECDSA, ML-DSA-87, joint address, Argon2id keystore, agile migration | Is the instruction authorised |
| Settlement | Cold instruments, Shamir 3-of-5, one-time pad, dual ledgers, two-custodian release, freeze switch | Who owns what when signatures fail |
| Agent | DID, scoped delegation, payment vouchers, reputation | How a machine spends safely |

Two structural choices should be declared up front.

The ledger uses an **account-balance model** rather than UTXO. A transaction names a sender, an amount, and a monotonically increasing nonce.

Serialisation is **canonical JSON** rather than fixed-width binary. The cost is size and parse time; the benefit is that a reader can open the chain file in a text editor and read every transaction.

---

## 3. Ledger structure

### 3.1 A block is a page

The header carries six fields, and its canonical JSON digest under SHA-256 is the block hash. The previous hash is written into the next header.

| Field | Type | Role |
|---|---|---|
| index | integer | Block height; genesis is 0 |
| timestamp | float | Block time, Unix seconds |
| prev_hash | 64 hex | Previous block hash; zeros at genesis |
| difficulty | integer | Required leading zero count |
| merkle_root | 64 hex | Merkle root over the transaction set |
| nonce | integer | Work counter |

To rewrite page 3 you must rewrite pages 3 through the end, and redo the work on each. That is the entire argument, and it is only as strong as the cost of redoing the work.

### 3.2 Merkle root

Transaction digests are folded pairwise, duplicating the last item on odd layers. The transaction digest deliberately excludes signature fields, so tx_id depends only on semantics. The Merkle root is computed over the complete transaction including signatures, so a change to any signature byte breaks both the transaction digest and the block hash.

### 3.3 Transactions

Ten fields: sender, ECDSA public key, ML-DSA public key, receiver, amount, fee, nonce, timestamp, signature, post-quantum signature. Static validation runs in a fixed order — presence, type and length bounds, integrality of amount and fee, nonce range, timestamp finiteness, size ceiling, address-to-key consistency, then both signatures. Any failure rejects the transaction before it reaches the pool.

An early version checked only that the amount was an integer, which accepted `True`, because Python treats booleans as integers, and accepted `NaN`, because it does not. Both are now rejected explicitly.

### 3.4 Why the ledger cannot use floating point

IEEE 754 double precision represents integers exactly up to 2^53, about 9.0 × 10^15. BEN denominates supply in 10^98 base units. Floating arithmetic on that scale loses precision silently: 10^98 + 1 evaluates to 10^98, and issuance would become undetectable.

The whole ledger therefore records in integers, and non-integral amounts are a hard validation failure rather than a rounding event.

### 3.5 Accounts and nonces

Each address holds a balance and a nonce. The pool expects a nonce equal to the on-chain nonce plus pending transactions from that address. At block assembly, debits are simulated in pool order against a scratch copy of balances. This closes a specific defect: comparing only against the on-chain nonce would let two transactions from one address inside a single block collide, with only the first applied.

---

## 4. Supply and issuance

| Parameter | Value |
|---|---|
| Total supply | 1 × 10^80 BEN |
| Base unit | 1 beno = 10^-18 BEN |
| Total in beno | 10^98 |
| Genesis premine | 10^78 BEN (1%) |
| Mineable | 9.9 × 10^79 BEN (99%) |
| Era length | 210,000 blocks |
| Era cap | 400 |

### 4.1 Why this number

10^80 is not an economic judgement. It is a precision stress test. Take the smallest unit to 10^-18 and the supply to the estimated atom count of the observable universe, and every place where an implementation reached for floating point becomes visible, because the books stop balancing.

The cost must be stated plainly: at this scale one BEN carries no unit-of-account meaning. The first era pays 2.3571 × 10^74 BEN per block.

### 4.2 Issuance

For era *e*, with *M* the mineable remainder, per-block subsidy is

```
S(e) = floor( M / 2^(e+1) / 210000 )
C(e) = 1% + 99% × (1 − 2^-(e+1))
```

| Era | Subsidy per block | Cumulative share |
|---|---|---|
| 0 | 2.3571 × 10^74 | 50.50000000% |
| 1 | 1.1786 × 10^74 | 75.25000000% |
| 2 | 5.8929 × 10^73 | 87.62500000% |
| 3 | 2.9464 × 10^73 | 93.81250000% |
| 4 | 1.4732 × 10^73 | 96.90625000% |
| 7 | 1.8415 × 10^72 | 99.61328125% |

Issuance approaches 100% monotonically and never reaches it. After era 400 the subsidy is zero and miners earn fees only.

### 4.3 The premine is a governance cost

Bitcoin allocates nothing at genesis, and that is a large part of why it was accepted. BEN writes 10^78 BEN to a founder address in the genesis block. The fact is public and verifiable, but documentation cannot dissolve its governance meaning. A public deployment should either remove the premine or lock it behind a multi-signature time lock written into consensus.

---

## 5. Transactions and dual signatures

Every transaction carries two signatures: ECDSA on secp256k1, and ML-DSA-87 under FIPS 204 at level 5. Verification is a conjunction. **There is no single-signature path in the code** — not a flag, not a fallback, not a compatibility branch.

| Item | Size / time |
|---|---|
| ECDSA signature | 64 bytes |
| ML-DSA public key | 2,592 bytes |
| ML-DSA private key | 4,896 bytes |
| ML-DSA signature | 4,627 bytes |
| Sign | ~0.24 s (pure Python) |
| Verify | ~0.05 s |

The trade is deliberate: post-quantum signatures buy security with size. Production use would require binary serialisation, public-key indexing, and signature aggregation.

### 5.1 Addresses

An address is 41 characters: prefix `BEN` plus the first 38 hex characters of SHA-256 over the concatenation of both public keys. Because both keys feed the hash, substituting either one produces a mismatched address and the transaction dies at the first check. Address version is resolved by length plus prefix together, so a v1 address beginning with `3` is never misread as `BEN3`.

Version 1 addresses carry no checksum, so a single mistyped character is silent. The BEN4 format appends four bytes of a domain-separated digest. Measured: 42 of 42 single-character substitutions detected, 37 of 37 transpositions detected.

A checksum detects typing errors. It does not authenticate a counterparty.

### 5.2 The keystore

Private keys are sealed before landing on disk: the passphrase is stretched with Argon2id (256 MiB, four passes, four lanes) into a 256-bit key, and AES-256-GCM authenticates the payload with header parameters bound as additional data. Any alteration to any byte fails decryption.

### 5.3 The verification pipeline

Static checks, nonce continuity, balance checks including pending pool entries, dual signature verification, pool admission, ordered debit simulation, and finally **independent replay**.

The last step matters most. Verification does not trust the local ledger file. It replays every transaction from genesis, recomputes balances and nonces, and compares field by field. Altering one amount by one beno triggers both a header mismatch and an invalid signature.

---

## 6. Proof of work and difficulty

A block is valid when its hash has *k* leading zeros. Expected attempts are 16^k. The hash is a single SHA-256 over canonical header JSON.

Difficulty adjusts against the last 20 blocks toward a 30-second target, clamped to [0.25, 4] in ratio, one level per step, bounded to [2, 6]. Below 21 blocks the previous difficulty is carried forward.

Three parts are deliberately coarse: a 20-block window instead of 2,016; 30 seconds instead of 600; and difficulty as a leading-zero count rather than a 256-bit target. Those choices serve observability on one machine. They are not production consensus parameters.

---

## 7. There is no network yet, and that changes everything

BEN has no network layer. Blocks are produced by a local process. No second node, no propagation, no relay, no orphan pool, no fork-choice rule. Strictly, it has local bookkeeping, not consensus.

Any discussion of resisting a 51% attack is void here. Without a hash-power market there is no share of it to seize.

What follows must be said without hedging. **At fixed difficulty 4, a laptop can re-mine three blocks in seconds.** Change an amount, recompute the nonces for every following block, and the hash chain is still self-consistent; `validate()` passes. The claim that tampering is detectable assumes the attacker does not redo the work, and that is not a strong assumption.

Bitcoin can claim infeasibility because an attacker would have to outrun the entire network's hash rate. The cost is the security, not the hash chain.

A minimum viable network layer needs four things: peer discovery and connection management; block and transaction broadcast with de-duplication; orphan handling and reorg logic; and choosing the main chain by **cumulative work rather than chain length**. Length-based selection invites a short-but-heavy chain attack. A median-time-past rule is also required.

Network first, everything else second. Cryptographic hardening without adversarial peers is a better lock on an open door.

---

## 8. Post-quantum design and algorithm agility

NIST published its first post-quantum standards in 2024 — FIPS 204 for signatures, FIPS 203 for key encapsulation — and set deprecation of RSA, ECDSA and EdDSA at 2030 and disallowance at 2035.

Real-world adoption is uneven: the majority of browser traffic now uses hybrid post-quantum key exchange, while certificate signatures remain conventional, because signing migration is far slower than key exchange. Mainnets signing real assets with post-quantum keys are still few.

BEN requires ML-DSA-87 from genesis, which places it at a point others must migrate to reach. That is a genuine design lead. It is not the same as being more secure, because the network and consensus layers are still absent.

### 8.1 Three adversaries

| Adversary | Capability | BEN response | Outcome |
|---|---|---|---|
| Classical cryptanalysis | Solve ECDLP or factor integers | Layer one falls; ML-DSA holds | Migratable |
| Quantum computer | Shor breaks ECDSA | Layer one falls; layer two holds | Migratable |
| Practical P=NP | All complexity assumptions void | All mathematical defence void | Settlement layer |

One frequently repeated claim deserves correction. The VP versus VNP result points toward P not equal to NP. That strengthens cryptography; it does not break it. The anxiety about polynomial-time integer factoring has not been substantiated, and the reported asymptotic improvement for factoring carries a constant so large that the estimated operation count for a 2048-bit modulus exceeds the atom count of the universe by a wide margin.

### 8.2 Three signature suites

| Suite | Signature | Hash | Address prefix | Status |
|---|---|---|---|---|
| dual-v1 | ECDSA + ML-DSA-87 | SHA-256 | BEN | Implemented |
| pq-only-v2 | ML-DSA-87 only | SHA3-256 | BEN2 | Implemented, not activated |
| hash-sig-v3 | SLH-DSA | BLAKE3 | BEN3 | Reserved |

Migration is carried by a proof object requiring both an authorisation signature under the old suite and a possession proof under the new one. The dual requirement is what stops an attacker who holds only the old key.

### 8.3 What agility does not buy

ML-DSA was standardised only in 2024 and its long-term security is still being assessed. Post-quantum schemes have fallen to classical attacks before — SIKE in 2022 is the clearest recent case. Stacking two locks spreads risk; it does not eliminate it. The pure-Python implementation is also not constant-time, so timing side channels remain open.

---

## 9. The agent layer

Through 2026 AI agents are moving from conversation to transaction. They call paid APIs, buy compute, and settle with each other. Three gaps block that: a machine has no identity, it receives a full private key rather than a scoped permission, and per-call micropayments of fractions of a cent do not belong on a chain.

Because every credential in this layer is dual-signed, the agent layer inherits the post-quantum property natively.

- **AgentDID** — `did:ben:<address>` with an agent card, self-certified by dual signature and verifiable offline.
- **Delegation** — a root key authorises a sub-key with scope, budget, expiry, and an authorisation counter; revocable, with a dual-signed revocation.
- **Voucher / payment channel** — each call signs a dual-signed voucher with a monotonic sequence number; N vouchers settle on-chain once.
- **Reputation registry** — structured feedback, append-only, dual-signed against forgery.

Agent credentials are offline-verifiable data structures. Once written on-chain they are tamper-evident, but they are not yet collectively agreed. Multi-party trust still requires the peer layer.

---

## 10. The settlement layer

When signatures fail wholesale, the ledger's record of ownership stops constraining anyone. What survives is exactly two things that do not rest on computational hardness: information-theoretic secrecy and physical possession.

**Cold instruments.** A 128-bit serial, an amount, a holder, a 256-bit one-time code under a scratch layer, and two custodian signature lines. The serial may be public; the code is the sole claim token and never enters an electronic device.

**Threshold split.** Shamir over GF(256), five shares, threshold three. Any three reconstruct. Any two yield a random value.

There is an operational trap worth stating: below threshold the program does not error — Lagrange interpolation still returns plausible bytes. Reconstruction must be checked against the SHA-256 digest of the master key.

The secrecy is information-theoretic: fewer than threshold shares carry exactly zero information, independent of the adversary's compute. But that strength depends on the shares actually being separate. Five shares in one directory describe a threshold that does not exist.

**One-time pad.** Migration instructions encrypted under truly random bytes, exactly as long as the plaintext, used once and destroyed. Length mismatches are rejected outright, which blocks the fatal misuse of reusing a pad.

**Dual ledger and two-person release.** Each instrument has exactly one state: issued or redeemed. At least two ledgers in separate places, reconciled periodically. Redemption requires both custodians present, enforced in code.

**Freeze switch.** `FREEZE.lock` puts the chain in frozen state: submissions refused, pool cleared, only subsidy recorded. Freezing does not stop an adversary with unlimited compute. It stops the operator's own process from continuing to write.

This layer preserves assets, not the chain. An information-theoretic authentication cannot replace a public-key signature.

---

## 11. Security analysis

| Attack | Result | Defence |
|---|---|---|
| Ledger tampering | Hash mismatch, signatures fail | Hash chain, Merkle root, replay |
| Inflation | Raised as suspected inflation | Supply curve fixed in consensus code |
| Double spend | Nonce monotonicity plus pool-order simulation | Nonce and balance checks |
| Key theft | Attacker can sign anything | Argon2id plus AES-GCM vault |
| Quantum attack | Layer one falls, layer two holds | Dual signatures |
| Practical P=NP | All signature layers void | Freeze, evacuate to cold instruments |
| 51% attack | History reorganisable | Not applicable; no network layer |
| Physical seizure | Redemption possible | Separate custody, two custodians |
| Coercion | Single custodian cannot release | Threshold plus two-person rule |
| Insider | Insufficient to release alone | 3-of-5 threshold, dual ledger |
| Supply-chain poisoning | Backdoor possible | Version pinning, offline install |
| Side channel | Possible key-bit leakage | Unresolved: not constant-time |

Bitcoin's catch-up probability formula does not apply here. It assumes an attacker competing under the same difficulty with a fixed hash-power share. With a single producer there is no competition, and applying the formula would yield a conclusion that looks rigorous and is wrong.

### The three statements this document will make

1. Under a classical attack model, the combination of dual signatures and hash chain makes tampering and forgery computationally infeasible.
2. Under a quantum attack model, the second signature layer still holds.
3. Under a model where every mathematical assumption fails, the chain offers no security and only the settlement layer preserves assets.

Anything beyond these three is an overstatement, including the phrase *absolute security*.

---

## 12. Against Bitcoin, item by item

| Dimension | Bitcoin | BEN |
|---|---|---|
| Supply | 21 million | 10^80 |
| Base unit | 1 satoshi = 10^-8 | 1 beno = 10^-18 |
| Issuance | Halving every 210,000 blocks | Half of remainder each 210,000 blocks |
| Genesis allocation | None | 1% premine |
| Ledger model | UTXO | Account balance plus nonce |
| Signature | ECDSA | ECDSA plus ML-DSA-87 |
| Post-quantum readiness | Industry migration 2029-2035 | Dual signatures from genesis |
| Algorithm swappable | Fixed in protocol | Three suites plus migration proof |
| Network | Global P2P | Single process |
| Security budget | Large global hash rate | No hash-power market |
| Settlement fallback | None | Cold instruments, 3-of-5, one-time pad |
| Audit status | Sixteen years public operation | Unaudited local demonstration |

The most informative row is network. Every other difference is a parameter or a component; the absence of a peer layer determines that BEN is a verifiable ledger format rather than a currency.

BEN's advantages cluster in three places: post-quantum security is native rather than migrated, algorithms are swappable rather than fixed, and there is a physical fallback when mathematics fails. All three are preparations for the future. Bitcoin's advantages are things it already has.

### Positioning

The wrong goal is another public chain coin. The position BEN can actually hold is a runnable reference design for a post-quantum machine economy. It is smaller, but reachable without hash power, capital, or licences.

---

## 13. Compliance and conclusion

Certain jurisdictions classify virtual-currency business activity as illegal financial activity and prohibit token issuance financing outright. This document is a technical description. It is not for fundraising, trading, speculation, or the promotion of returns. Technical feasibility is not legal feasibility.

BEN's point is not to become another coin. It is to put several questions that are usually discussed separately into one set of code that can be checked.

- When the public-key layer faces quantum and algorithmic advances, how does a ledger buy migration time? Dual signatures and agile migration.
- When mathematics fails entirely, can ownership fall back to physical possession and information-theoretic secrecy? Cold instruments, threshold sharing, one-time pad.
- When AI agents become economic actors, how does a machine spend without unlimited authority? DID, scoped delegation, vouchers.

What it still lacks is the step that separates a ledger from a currency: a network with adversaries. Until that exists, everything described here is a design that runs and can be reviewed. That is not a failure. Every chain now running started in exactly this state.

---

## Appendix. Core parameters

| Constant | Value |
|---|---|
| DECIMALS / UNIT | 18 / 10^18 |
| TOTAL_UNITS | 10^98 beno |
| GENESIS_UNITS | TOTAL_UNITS / 100 |
| ERA_BLOCKS / MAX_ERAS | 210,000 / 400 |
| INITIAL_DIFFICULTY | 4 |
| RETARGET_WINDOW / TARGET | 20 blocks / 30 s |
| MIN / MAX_DIFFICULTY | 2 / 6 |
| MAX_TX_PER_BLOCK | 50 |
| MAX_TX_BYTES | 64 KiB |
| ADDRESS | BEN + SHA-256(pk ‖ pq)[:38] |
| ML-DSA-87 | pk 2,592 B / sk 4,896 B / sig 4,627 B |
| Argon2id | 256 MiB / t=4 / p=4 |

## Reproducing

```bash
python -m pip install -r requirements.txt
python ben_crypto.py selftest
python ben_chain.py verify
python ben_chain.py info
```

## References

1. S. Nakamoto. *Bitcoin: A Peer-to-Peer Electronic Cash System.* 2008.
2. NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard.* 2024.
3. NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard.* 2024.
4. NIST. *NIST IR 8547: Transition to Post-Quantum Cryptography Standards.* 2026.
5. NIST. *FIPS 197: Advanced Encryption Standard.* 2001.
6. A. Shamir. *How to share a secret.* Communications of the ACM 22(11): 612–613, 1979.
7. B. Kaliski et al. *RFC 9106: Argon2 Memory-Hard Function for Password Hashing.* IETF, 2021.
8. G. S. Vernam. *Cipher Printing Telegraph Systems.* 1926.
9. Ethereum Foundation. *ERC-8004: Trustless Agents.* 2026.
10. Coinbase. *x402: HTTP 402 Payment Protocol.* 2025–2026.
11. P. W. Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* SIAM J. Comput., 1997.
