"""
clique.py - Clique-style Proof-of-Authority consensus (EDUCATIONAL).

Clique (Ethereum EIP-225) is a PoA engine: a fixed set of authorized
validators ("signers") take turns sealing blocks. There is no mining and no
stake - trust is placed in a known, permissioned committee. This module
implements the parts that make Clique interesting:

  * round-robin sealing with in-turn / out-of-turn difficulty,
  * the "recently signed" fairness rule (a signer cannot seal too often),
  * on-chain governance: signers VOTE to add or remove other signers, and a
    change takes effect once more than half the current signers agree.

The rolling authorization state (who may sign, pending votes, recent signers)
is captured by a Snapshot, exactly as in go-ethereum's clique package.

EDUCATIONAL: parameters are toy-sized and code favors clarity over the
production reference. Not audited; not for real networks or funds.
"""

import hashlib

from crypto import (
    address,
    private_to_public,
    sign as ecdsa_sign,
    verify as ecdsa_verify,
)

# Block difficulties. An "in-turn" seal (from the validator whose turn it is)
# is worth more than an "out-of-turn" seal, so the canonical in-turn chain wins.
DIFF_INTURN = 2
DIFF_NOTURN = 1

ZERO_HASH = "0" * 64


class ValidationError(Exception):
    """Raised when a block violates the PoA consensus rules."""


class Block:
    """
    A PoA block header (payload/transactions are out of scope for this demo).

    Governance vote is embedded in the header, mirroring Clique:
      * beneficiary = the address being voted on (None => no vote),
      * authorize   = True to add that address, False to remove it.
    The seal is an ECDSA signature over `seal_hash()` and carries the signer's
    public key so any node can recover the signer's address and verify it.
    """

    def __init__(self, number, parent_hash, timestamp, beneficiary=None,
                 authorize=None, difficulty=0, signer_pubkey=None,
                 signature=None):
        self.number = number
        self.parent_hash = parent_hash
        self.timestamp = timestamp
        self.beneficiary = beneficiary      # vote target address, or None
        self.authorize = authorize          # True=add, False=remove, None=no vote
        self.difficulty = difficulty
        self.signer_pubkey = signer_pubkey  # EC point (x, y)
        self.signature = signature          # (r, s)

    # -- serialization / hashing -------------------------------------------
    def _seal_payload(self):
        """Canonical bytes that the signer commits to (everything but the seal)."""
        return "|".join([
            str(self.number),
            self.parent_hash,
            str(self.timestamp),
            self.beneficiary or "",
            "" if self.authorize is None else ("1" if self.authorize else "0"),
            str(self.difficulty),
        ]).encode("ascii")

    def seal_hash(self):
        return hashlib.sha256(self._seal_payload()).digest()

    def hash(self):
        """Full block hash including the seal; used for parent linkage."""
        h = hashlib.sha256()
        h.update(self.seal_hash())
        if self.signature is not None:
            r, s = self.signature
            h.update(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return h.hexdigest()

    # -- sealing / verification --------------------------------------------
    def sign(self, priv):
        self.signer_pubkey = private_to_public(priv)
        self.signature = ecdsa_sign(self.seal_hash(), priv)

    @property
    def signer_address(self):
        return address(self.signer_pubkey)

    def verify_seal(self):
        """True iff the ECDSA seal is valid for the embedded public key."""
        if self.signer_pubkey is None or self.signature is None:
            return False
        return ecdsa_verify(self.seal_hash(), self.signature, self.signer_pubkey)

    @classmethod
    def genesis(cls, timestamp=0):
        """Unsigned genesis block (authorized signers live in the snapshot)."""
        return cls(0, ZERO_HASH, timestamp, difficulty=0)


class _Vote:
    """A single pending vote cast by `signer` about `target`."""
    __slots__ = ("signer", "number", "target", "authorize")

    def __init__(self, signer, number, target, authorize):
        self.signer = signer
        self.number = number
        self.target = target
        self.authorize = authorize


class Snapshot:
    """
    Authorization state as of a given block: the signer set, the recent-signer
    window, and pending governance votes. `apply()` folds one block forward.
    """

    def __init__(self, number, block_hash, signers, epoch):
        self.number = number
        self.hash = block_hash
        self.signers = set(signers)      # authorized addresses
        self.epoch = epoch               # checkpoint interval (votes reset)
        self.recents = {}                # block_number -> signer (recent window)
        self.votes = []                  # list[_Vote]
        self.tally = {}                  # target -> {"authorize": bool, "votes": int}

    # -- helpers -----------------------------------------------------------
    def copy(self):
        s = Snapshot(self.number, self.hash, self.signers, self.epoch)
        s.recents = dict(self.recents)
        s.votes = [_Vote(v.signer, v.number, v.target, v.authorize) for v in self.votes]
        s.tally = {t: dict(d) for t, d in self.tally.items()}
        return s

    def signers_sorted(self):
        # Fixed-length lowercase hex => lexical order matches byte order (Clique sorts by bytes).
        return sorted(self.signers)

    def inturn(self, number, signer):
        """The in-turn signer for block `number` is signers_sorted[number % N]."""
        signers = self.signers_sorted()
        return signers[number % len(signers)] == signer

    def _valid_vote(self, target, authorize):
        exists = target in self.signers
        return (authorize and not exists) or (not authorize and exists)

    def _cast(self, target, authorize):
        if not self._valid_vote(target, authorize):
            return False
        if target in self.tally:
            self.tally[target]["votes"] += 1
        else:
            self.tally[target] = {"authorize": authorize, "votes": 1}
        return True

    def _uncast(self, target, authorize):
        rec = self.tally.get(target)
        if rec is None or rec["authorize"] != authorize:
            return False
        rec["votes"] -= 1
        if rec["votes"] <= 0:
            del self.tally[target]
        return True

    def _rebuild_tally(self):
        self.tally = {}
        for v in self.votes:
            self._cast(v.target, v.authorize)

    # -- validation --------------------------------------------------------
    def validate(self, block):
        """Check a block against consensus rules. Raise ValidationError on failure."""
        if not self.signers:
            raise ValidationError("empty signer set")
        signer = block.signer_address
        if signer not in self.signers:
            raise ValidationError("unauthorized signer: %s" % signer)
        if signer in self.recents.values():
            raise ValidationError("signer %s signed too recently" % signer)
        expected = DIFF_INTURN if self.inturn(block.number, signer) else DIFF_NOTURN
        if block.difficulty != expected:
            raise ValidationError(
                "bad difficulty for %s: got %d expected %d (in-turn=%s)"
                % (signer, block.difficulty, expected,
                   self.inturn(block.number, signer)))
        if block.number % self.epoch == 0 and block.beneficiary:
            raise ValidationError("vote not allowed on epoch checkpoint block")

    # -- state transition --------------------------------------------------
    def apply(self, block):
        """Return a NEW snapshot advanced by `block` (block must already validate)."""
        snap = self.copy()
        number = block.number
        signer = block.signer_address

        # Slide the recent-signer window forward.
        limit = len(snap.signers) // 2 + 1
        if number >= limit:
            snap.recents.pop(number - limit, None)
        if signer not in snap.signers:                       # defensive
            raise ValidationError("unauthorized signer: %s" % signer)
        if signer in snap.recents.values():
            raise ValidationError("signer %s signed too recently" % signer)
        snap.recents[number] = signer

        # A signer may change its mind: drop its previous vote on this target.
        for i, v in enumerate(snap.votes):
            if v.signer == signer and v.target == block.beneficiary:
                snap._uncast(v.target, v.authorize)
                del snap.votes[i]
                break

        # Record the new vote (if any).
        if block.beneficiary:
            if snap._cast(block.beneficiary, block.authorize):
                snap.votes.append(_Vote(signer, number, block.beneficiary, block.authorize))

        # Has the target crossed a strict majority of current signers?
        target = block.beneficiary
        if target and target in snap.tally and \
                snap.tally[target]["votes"] > len(snap.signers) // 2:
            authorize = snap.tally[target]["authorize"]
            if authorize:
                snap.signers.add(target)
            else:
                snap.signers.discard(target)
                # A removed signer's own votes and recent-seal no longer count.
                snap.votes = [v for v in snap.votes if v.signer != target]
                snap.recents = {n: s for n, s in snap.recents.items() if s != target}
            # Discard all votes about the just-changed target, then recount.
            snap.votes = [v for v in snap.votes if v.target != target]
            snap._rebuild_tally()

        # Epoch checkpoint: flush all pending votes.
        if number % snap.epoch == 0:
            snap.votes = []
            snap.tally = {}

        snap.number = number
        snap.hash = block.hash()
        return snap


class Blockchain:
    """A chain of PoA blocks plus the snapshot after each block."""

    def __init__(self, genesis_signers, epoch=30, genesis_timestamp=0):
        self.epoch = epoch
        genesis = Block.genesis(genesis_timestamp)
        self.blocks = [genesis]
        self.snapshots = [Snapshot(0, genesis.hash(), genesis_signers, epoch)]

    @property
    def head(self):
        return self.blocks[-1]

    @property
    def snapshot(self):
        return self.snapshots[-1]

    def add_block(self, block):
        """Validate and append a block. Raise ValidationError if it is invalid."""
        parent = self.head
        if block.number != parent.number + 1:
            raise ValidationError(
                "non-sequential number: %d after %d" % (block.number, parent.number))
        if block.parent_hash != parent.hash():
            raise ValidationError("parent hash mismatch")
        if not block.verify_seal():
            raise ValidationError("invalid signature seal")
        snap = self.snapshot
        snap.validate(block)
        new_snap = snap.apply(block)
        self.blocks.append(block)
        self.snapshots.append(new_snap)
        return new_snap


# --- producer helpers -------------------------------------------------------
def inturn_signer(snapshot, number):
    """Address of the validator whose turn it is to seal block `number`."""
    signers = snapshot.signers_sorted()
    return signers[number % len(signers)]


def make_block(chain, priv, vote=None, timestamp=None, difficulty=None):
    """
    Build and seal the next block with private key `priv`.

    vote: optional (target_address, authorize) to embed a governance vote.
    difficulty: override for tests; otherwise derived from in-turn status.
    """
    parent = chain.head
    number = parent.number + 1
    snap = chain.snapshot
    signer_addr = address(private_to_public(priv))
    if difficulty is None:
        difficulty = DIFF_INTURN if snap.inturn(number, signer_addr) else DIFF_NOTURN
    beneficiary = authorize = None
    if vote is not None:
        beneficiary, authorize = vote
    blk = Block(
        number=number,
        parent_hash=parent.hash(),
        timestamp=number if timestamp is None else timestamp,
        beneficiary=beneficiary,
        authorize=authorize,
        difficulty=difficulty,
    )
    blk.sign(priv)
    return blk


def eligible_signers(snapshot, number):
    """
    Signers permitted to seal block `number`, in-turn signer first.

    Excludes anyone inside the recent-signer window (the fairness rule). This
    mirrors Clique liveness: if the in-turn signer is unavailable or muted by
    the recent-window rule, an out-of-turn signer seals instead (lower diff).
    """
    inturn = inturn_signer(snapshot, number)
    recent = set(snapshot.recents.values())
    order = [inturn] + [s for s in snapshot.signers_sorted() if s != inturn]
    return [s for s in order if s not in recent]


def mint(chain, keys, vote=None):
    """
    Seal the next block with the best eligible authority (in-turn if allowed,
    else an out-of-turn signer). Difficulty is derived automatically.

    keys: dict address -> private key for the authorities.
    Returns (block, signer_address).
    """
    number = chain.head.number + 1
    candidates = eligible_signers(chain.snapshot, number)
    if not candidates:
        raise ValidationError("no eligible signer for block %d" % number)
    signer_addr = candidates[0]
    blk = make_block(chain, keys[signer_addr], vote=vote)
    chain.add_block(blk)
    return blk, signer_addr
