"""
test_poa.py - Correctness tests for the Clique-style PoA chain.

Run:  python -m unittest -v
 or:  python test_poa.py

Covered:
  * ECDSA sign/verify round-trip and forgery rejection,
  * a round-robin chain of valid blocks accepts and links cleanly,
  * an unauthorized signer is rejected,
  * a wrong difficulty is rejected,
  * the "recently signed" fairness rule is enforced,
  * a majority vote ADDS a validator, and another REMOVES one,
  * a tampered block breaks its seal.
"""

import unittest

import crypto
from crypto import gen_private_key, private_to_public, address
from clique import (
    Blockchain,
    ValidationError,
    make_block,
    mint,
    inturn_signer,
    DIFF_INTURN,
    DIFF_NOTURN,
)


def make_authorities(n):
    """Return (keys: addr->priv, addrs: list) for n validators."""
    keys = {}
    for _ in range(n):
        priv = gen_private_key()
        keys[address(private_to_public(priv))] = priv
    return keys, list(keys)


class TestECDSA(unittest.TestCase):
    def test_sign_verify_roundtrip(self):
        priv = gen_private_key()
        pub = private_to_public(priv)
        digest = crypto.hashlib.sha256(b"authorize block").digest()
        sig = crypto.sign(digest, priv)
        self.assertTrue(crypto.verify(digest, sig, pub))

    def test_forgery_rejected(self):
        priv = gen_private_key()
        pub = private_to_public(priv)
        digest = crypto.hashlib.sha256(b"real message").digest()
        sig = crypto.sign(digest, priv)
        # Same signature over a DIFFERENT message must not verify.
        other = crypto.hashlib.sha256(b"tampered message").digest()
        self.assertFalse(crypto.verify(other, sig, pub))
        # Signature must not verify under a DIFFERENT public key.
        wrong_pub = private_to_public(gen_private_key())
        self.assertFalse(crypto.verify(digest, sig, wrong_pub))
        # A mangled (r, s) must not verify.
        r, s = sig
        self.assertFalse(crypto.verify(digest, (r, (s + 1) % crypto.N), pub))


class TestChain(unittest.TestCase):
    def setUp(self):
        self.keys, self.addrs = make_authorities(3)
        self.chain = Blockchain(genesis_signers=self.addrs, epoch=30)

    def test_roundrobin_chain_accepts_and_links(self):
        for _ in range(6):
            mint(self.chain, self.keys)
        self.assertEqual(self.chain.head.number, 6)
        # Every parent_hash points at the actual parent, and every seal verifies.
        for i in range(1, len(self.chain.blocks)):
            child = self.chain.blocks[i]
            parent = self.chain.blocks[i - 1]
            self.assertEqual(child.parent_hash, parent.hash())
            self.assertTrue(child.verify_seal())

    def test_unauthorized_signer_rejected(self):
        outsider = gen_private_key()  # not in the signer set
        blk = make_block(self.chain, outsider, difficulty=DIFF_NOTURN)
        self.assertTrue(blk.verify_seal())  # signature itself is valid...
        with self.assertRaises(ValidationError):  # ...but signer is not authorized
            self.chain.add_block(blk)
        self.assertEqual(self.chain.head.number, 0)

    def test_wrong_difficulty_rejected(self):
        number = self.chain.head.number + 1
        signer = inturn_signer(self.chain.snapshot, number)  # this signer is in-turn
        # Claim out-of-turn difficulty while actually being in-turn -> invalid.
        blk = make_block(self.chain, self.keys[signer], difficulty=DIFF_NOTURN)
        with self.assertRaises(ValidationError):
            self.chain.add_block(blk)

    def test_recently_signed_rule(self):
        # With 3 signers, limit = 3//2 + 1 = 2, so a signer cannot seal two of
        # any two consecutive blocks. Seal block 1 in-turn, then have the SAME
        # signer try block 2 out-of-turn.
        b1, signer1 = mint(self.chain, self.keys)
        # Build block 2 signed again by signer1 with the correct out-of-turn diff.
        n = self.chain.head.number + 1
        is_inturn = self.chain.snapshot.inturn(n, signer1)
        diff = DIFF_INTURN if is_inturn else DIFF_NOTURN
        blk = make_block(self.chain, self.keys[signer1], difficulty=diff)
        with self.assertRaises(ValidationError):
            self.chain.add_block(blk)

    def test_vote_adds_validator(self):
        dave = gen_private_key()
        dave_addr = address(private_to_public(dave))
        self.keys[dave_addr] = dave
        self.assertNotIn(dave_addr, self.chain.snapshot.signers)
        # Cast add-votes until a strict majority passes.
        for _ in range(3):
            mint(self.chain, self.keys, vote=(dave_addr, True))
            if dave_addr in self.chain.snapshot.signers:
                break
        self.assertIn(dave_addr, self.chain.snapshot.signers)
        self.assertEqual(len(self.chain.snapshot.signers), 4)
        # Dave can now seal in-turn once the recent-signer window clears.
        def dave_ready():
            n = self.chain.head.number + 1
            return (inturn_signer(self.chain.snapshot, n) == dave_addr
                    and dave_addr not in self.chain.snapshot.recents.values())
        while not dave_ready():
            mint(self.chain, self.keys)
        blk, signer = mint(self.chain, self.keys)
        self.assertEqual(signer, dave_addr)
        self.assertEqual(blk.difficulty, DIFF_INTURN)

    def test_vote_removes_validator(self):
        victim = self.chain.snapshot.signers_sorted()[0]
        for _ in range(4):
            mint(self.chain, self.keys, vote=(victim, False))
            if victim not in self.chain.snapshot.signers:
                break
        self.assertNotIn(victim, self.chain.snapshot.signers)
        self.assertEqual(len(self.chain.snapshot.signers), 2)

    def test_tampered_block_breaks_seal(self):
        blk = make_block(self.chain, self.keys[inturn_signer(self.chain.snapshot, 1)])
        self.assertTrue(blk.verify_seal())
        blk.timestamp += 1  # mutate a sealed field
        self.assertFalse(blk.verify_seal())


if __name__ == "__main__":
    unittest.main(verbosity=2)
