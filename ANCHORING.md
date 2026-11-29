# Anchoring BEN blocks to a public chain

BEN runs as a local chain. That is fine for experimentation and useless as a
public claim: anyone can say "my ledger was not rewritten" and nobody can check.

Anchoring fixes the checking part without touching consensus, keys, or value.
Every so often, one block is compressed into a short byte string and published
on a public chain as an `OP_RETURN` output (Bitcoin) or as transaction calldata
(EVM). From then on, the block's existence at that moment is a fact that a
third party can verify against a ledger nobody in this repository controls.

## What the payload contains

```
BEN1|<height>|<block hash, first 32 hex chars>|<merkle root, first 16 hex chars>
```

Example, block 28:

```
BEN1|28|000000e3889cd6addde6b00385ffbcef|5c560592c0758217
```

57 bytes. One `OP_RETURN` output holds up to 80, so it fits with room to spare.
The full block hash and the full Merkle root are kept in the local anchor
record, so verification has something exact to compare against.

## Two carriers, same bytes

| Carrier | Field | Value |
|---|---|---|
| Bitcoin | `scriptPubKey` | `6a39...` — `OP_RETURN`, push length, hex payload |
| EVM | transaction `data` | `0x...` — the same bytes as calldata |

Nothing is broadcast by this repository. `ben_anchor.py` builds the payload,
writes the record, and prints the exact `createrawtransaction` command. Sending
it is a separate act, done by whoever holds a wallet, and it is their decision —
not a feature of the code.

## Usage

```bash
python ben_anchor.py make                # anchor the newest block
python ben_anchor.py make --index 28     # anchor a specific block
python ben_anchor.py make --index 28 --out anchor_28.json
python ben_anchor.py verify anchor_28.json
python ben_anchor.py list
```

`verify` reloads the chain, recomputes the block hash and Merkle root, and
reproduces the payload. If the local chain has been rewritten, the check fails
with a reason instead of a boolean shrug.

## Automatic anchors

The mining process writes an anchor record every tenth block (`#30`, `#40`,
...), appends it to `anchors.jsonl`, and logs the payload string to the mining
log. Duplicate records for the same block collapse into one.

## What this proves, and what it does not

It proves **ordering and immutability**: this block existed, with this hash, at
this time, and it has not changed since.

It does not prove that the chain is *correct*, that the supply was issued
honestly, or that the operator is trustworthy. A public timestamp certifies
when something existed, never whether it should have.

It is also not a bridge. No value moves, no token is issued, no contract is
deployed. The payload is a notary stamp, not a financial instrument.
