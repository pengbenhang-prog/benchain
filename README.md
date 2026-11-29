# BEN

A small proof-of-work blockchain written in Python. It borrows Bitcoin's shape — SHA-256 hash chain, Merkle root in the header, leading-zero proof of work, account/nonce ledger — and then adds a post-quantum signature layer on top of secp256k1.

Fixed supply: 10^80 BEN. Accounting is integer-only, at 10^-18 BEN per unit, because 10^98 smallest units is far outside what floating point can hold exactly.

This is a reference implementation for reading and local experimentation. It is not audited, it has no peer-to-peer network, and it is not connected to any market.

## What is here

- Block structure, Merkle root, hash chain, proof of work with difficulty retargeting
- A ledger with balances and per-account nonces, rebuilt independently from the chain during verification (the stored balances are not trusted)
- Double signatures: every transaction carries an ECDSA signature (secp256k1) and an ML-DSA-87 signature (FIPS 204, level 5). Both must verify.
- An encrypted keystore: Argon2id KDF, AES-256-GCM or ChaCha20-Poly1305 payload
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

**Dual signatures.** ECDSA alone is broken by Shor's algorithm; ML-DSA alone is a 2024 standard with less field time. Verifying both means an attacker has to break both. The cost is size: an ML-DSA-87 signature is 4627 bytes, roughly 70 times an ECDSA signature.

**Difficulty.** Retargeting adjusts the number of leading zeros, clamped to 2–6. That granularity is coarse on purpose; it keeps local experiments short.

## Known weaknesses

- The proof-of-work check is `hash.startswith("0" * difficulty)`. Fine for demonstration, useless as a real target.
- `Block.mine()` loops in pure Python with no early exit and no nonce space management beyond a 2^31 cap.
- Signature verification is not constant time, so timing side channels exist in principle.
- The whole chain lives in one JSON file, rewritten in full on every block.

## License

MIT. See LICENSE.
