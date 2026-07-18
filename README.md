# proof-of-authority-chain

**A from-scratch, Clique-style Proof-of-Authority blockchain: a fixed committee of validators seals blocks round-robin, and they vote each other in and out on-chain.**

## What this is

Proof-of-Authority (PoA) is a permissioned consensus mechanism where a known,
fixed set of authorized validators ("signers") take turns producing blocks -
there is no mining (Proof-of-Work) and no staking (Proof-of-Stake). Trust rests
on the identities of the validators rather than on burned energy or locked
capital, which is why PoA is used for consortium and private chains and for
Ethereum test networks. This project is a compact, readable implementation of
**Clique** (Ethereum's PoA engine, EIP-225): round-robin sealing with in-turn /
out-of-turn difficulty, a fairness rule that stops any signer from dominating,
and on-chain governance where signers vote to add or remove other signers.

It is built for learning, using real elliptic-curve signatures (secp256k1
ECDSA) so block seals are genuine public-key cryptography, not a stand-in.

## How it works

The authorization state at any height is captured by a **Snapshot** (the signer
set, a recent-signer window, and pending votes), exactly as in go-ethereum's
`clique` package. For each new block:

1. **Seal.** The producer signs the block's `seal_hash` (SHA-256 over all header
   fields except the seal) with its secp256k1 private key using ECDSA. The block
   carries the public key, so any node recovers the signer's address
   (`sha256(pubkey)[-20:]`) and verifies the seal.
2. **Authorization.** The recovered signer must be in the snapshot's signer set.
   A cryptographically valid signature from a non-member is still rejected.
3. **Round-robin turn.** For block `n`, the *in-turn* signer is
   `sorted(signers)[n % len(signers)]`. An in-turn seal has difficulty
   `DIFF_INTURN = 2`; any other authorized signer may still seal out-of-turn with
   `DIFF_NOTURN = 1`, so the canonical in-turn chain accumulates more difficulty
   and wins. The header's declared difficulty must match its in-turn status.
4. **Fairness ("recently signed").** A signer may seal at most one block per
   `limit = floor(N/2) + 1` consecutive blocks. The snapshot keeps a sliding
   window of recent signers and rejects a signer who is still inside it.
5. **Governance vote.** A block header can embed one vote: `beneficiary` = the
   address being voted on, `authorize` = add (`True`) or remove (`False`). Votes
   are tallied per target; when a target crosses a **strict majority** of the
   current signers (`votes > floor(N/2)`), the change is applied immediately and
   all votes about that target are discarded. Epoch (checkpoint) blocks carry no
   vote and flush the pending tally.

The result: blocks link parent -> child by hash, every seal is verifiable, an
outsider can never produce an accepted block, and the validator set evolves only
by majority consent recorded on the chain itself.

## Features

- Real **secp256k1 ECDSA** (keygen, sign, verify) implemented from scratch with
  Python big-ints; keys and nonces from `secrets` (CSPRNG), never `random`.
- **Round-robin sealing** with in-turn (diff 2) / out-of-turn (diff 1) rules and
  automatic canonical-chain weighting.
- **Recently-signed fairness rule** (`floor(N/2)+1` window) enforced on validate.
- **On-chain add / remove voting** with strict-majority tallying, vote changes,
  epoch checkpoints, and correct cleanup when a signer is removed.
- **Snapshot** state machine (`validate` + `apply`) mirroring go-ethereum Clique.
- Rejects unauthorized signers, wrong difficulty, stale/recent signers,
  non-sequential numbers, bad parent links, and tampered (re-hashed) blocks.
- `--demo` script plus a `unittest` suite that verifies every claim above.

## Tech stack

- **Python 3.8+** (developed on 3.13), standard library only.
- `hashlib` (SHA-256), `secrets` (CSPRNG), big-int `pow` for field/curve math and
  modular inverse, `argparse`, `unittest`.
- No third-party packages. See `requirements.txt`.

## Installation

```bash
git clone https://github.com/arpitgupta369/proof-of-authority-chain.git
cd proof-of-authority-chain
# No dependencies to install. Just check your Python:
python --version   # need >= 3.8 (uses pow(x, -1, m))
```

## Usage

Run the demo:

```bash
python poa_chain.py --demo
```

Expected output (addresses/hashes vary per run because keys are random):

```text
==============================================================
1. VALIDATORS SEAL BLOCKS ROUND-ROBIN
==============================================================
  block #1  by Carol   diff=2 (in-turn)  hash=997b76385e48
  block #2  by Bob     diff=2 (in-turn)  hash=073e8727d12d
  block #3  by Alice   diff=2 (in-turn)  hash=9b4ee9fbae8c
  block #4  by Carol   diff=2 (in-turn)  hash=1599acd74f8b

==============================================================
2. UNAUTHORIZED SIGNER IS REJECTED
==============================================================
  Mallory 0x73f4827ee6b5f321...  (NOT in the signer set)
  Mallory's ECDSA seal is cryptographically valid : True
  [OK] rejected by consensus -> unauthorized signer: 0x73f4827ee6b5f321...

==============================================================
3. VOTE TO ADD A NEW VALIDATOR (Dave)
==============================================================
  block #5  Bob    votes ADD Dave  -> tally recorded
  block #6  Alice  votes ADD Dave  -> PASSED, Dave is now a validator

==============================================================
4. THE NEW VALIDATOR SEALS A BLOCK
==============================================================
  block #7 sealed by Dave    diff=2 (in-turn)  hash=b53050fc206c
```

Run the test suite:

```bash
python -m unittest -v
```

```text
test_forgery_rejected ... ok
test_recently_signed_rule ... ok
test_roundrobin_chain_accepts_and_links ... ok
test_sign_verify_roundtrip ... ok
test_tampered_block_breaks_seal ... ok
test_unauthorized_signer_rejected ... ok
test_vote_adds_validator ... ok
test_vote_removes_validator ... ok
test_wrong_difficulty_rejected ... ok
----------------------------------------------------------------------
Ran 9 tests in 1.1s

OK
```

## Project structure

```text
proof-of-authority-chain/
|-- crypto.py         # secp256k1 ECDSA: keygen, sign, verify, address derivation
|-- clique.py         # Block, Snapshot, Blockchain, PoA rules + governance votes
|-- poa_chain.py      # --demo: sealing, rejection, add-validator vote
|-- test_poa.py       # unittest suite (9 tests) verifying correctness
|-- requirements.txt  # (stdlib only - no dependencies)
|-- LICENSE           # MIT
|-- .gitignore
`-- README.md
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT
constant-time, and NOT suitable for production or for securing real funds.**

Deliberate simplifications, stated so you know exactly where this differs from a
production Clique engine:

- The ECDSA in `crypto.py` is textbook and **not side-channel / constant-time
  hardened**; do not use it to protect anything of value.
- Addresses use `sha256(pubkey)[-20:]` because the standard library ships SHA3,
  not Ethereum's **keccak256** (different padding). The security argument
  (address binds to the key) is unchanged, but the addresses are not
  Ethereum-compatible.
- Blocks carry no transactions/state root and no P2P layer or fork-choice across
  competing chains; a single canonical chain is built in-process. Epoch is a
  small toy value. Edge cases around signer-set changes mid-window are handled
  simply rather than to the exact go-ethereum reference.

All key and nonce material is generated with `secrets` (a CSPRNG); the `random`
module is never used for anything secret. Use this to understand how PoA
consensus, in-turn scheduling, and on-chain validator governance actually work -
not as a chain to deploy.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
