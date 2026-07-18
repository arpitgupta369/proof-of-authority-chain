"""
poa_chain.py - Runnable demo of the Clique-style Proof-of-Authority chain.

Run:  python poa_chain.py --demo   (or just: python poa_chain.py)

The demo shows the three behaviors that define PoA:
  1. authorized validators seal blocks round-robin (in-turn),
  2. an UNAUTHORIZED signer's block is rejected,
  3. the validators VOTE to add a new validator, who then seals a block.

Console output is plain ASCII so it renders under Windows cp1252.
"""

import argparse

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


def _new_authority():
    priv = gen_private_key()
    return priv, address(private_to_public(priv))


def rule(title):
    print("\n" + "=" * 62)
    print(title)
    print("=" * 62)


def demo():
    # -- set up three founding authorities ---------------------------------
    rule("SETUP: three founding validators")
    keys = {}
    names = {}
    for label in ("Alice", "Bob", "Carol"):
        priv, addr = _new_authority()
        keys[addr] = priv
        names[addr] = label
        print("  %-6s %s" % (label, addr))

    chain = Blockchain(genesis_signers=list(keys), epoch=30, genesis_timestamp=0)
    print("\n  Genesis sealed. Authorized signers: %d" % len(chain.snapshot.signers))

    # -- 1. authorities produce blocks round-robin -------------------------
    rule("1. VALIDATORS SEAL BLOCKS ROUND-ROBIN")
    for _ in range(4):
        blk, signer = mint(chain, keys)
        diff = "in-turn" if blk.difficulty == DIFF_INTURN else "out-of-turn"
        print("  block #%d  by %-6s  diff=%d (%s)  hash=%s"
              % (blk.number, names[signer], blk.difficulty, diff, blk.hash()[:12]))
    print("\n  chain height=%d  signers=%d" % (chain.head.number, len(chain.snapshot.signers)))

    # -- 2. an unauthorized signer is rejected -----------------------------
    rule("2. UNAUTHORIZED SIGNER IS REJECTED")
    mallory_priv, mallory_addr = _new_authority()
    print("  Mallory %s  (NOT in the signer set)" % mallory_addr)
    # Mallory forges a block with a valid ECDSA signature over her own key...
    forged = make_block(chain, mallory_priv, difficulty=DIFF_NOTURN)
    print("  Mallory's ECDSA seal is cryptographically valid : %s" % forged.verify_seal())
    try:
        chain.add_block(forged)
        print("  [FAIL] forged block was accepted!")
    except ValidationError as e:
        print("  [OK] rejected by consensus -> %s" % e)
    print("  chain height still=%d (unchanged)" % chain.head.number)

    # -- 3. vote to add a new validator ------------------------------------
    rule("3. VOTE TO ADD A NEW VALIDATOR (Dave)")
    dave_priv, dave_addr = _new_authority()
    keys[dave_addr] = dave_priv
    names[dave_addr] = "Dave"
    print("  Proposed new validator Dave %s" % dave_addr)
    print("  Need > %d of %d votes to pass.\n"
          % (len(chain.snapshot.signers) // 2, len(chain.snapshot.signers)))

    while dave_addr not in chain.snapshot.signers:
        blk, signer = mint(chain, keys, vote=(dave_addr, True))
        added = dave_addr in chain.snapshot.signers
        print("  block #%d  %-6s votes ADD Dave  -> %s"
              % (blk.number, names[signer],
                 "PASSED, Dave is now a validator" if added
                 else "tally recorded"))

    print("\n  signer set is now (%d):" % len(chain.snapshot.signers))
    for a in chain.snapshot.signers_sorted():
        print("    - %-6s %s" % (names.get(a, "?"), a))

    # -- Dave now takes his turn -------------------------------------------
    rule("4. THE NEW VALIDATOR SEALS A BLOCK")
    # Advance until Dave is both in-turn AND clear of the recent-signer window.
    def dave_ready():
        n = chain.head.number + 1
        return (inturn_signer(chain.snapshot, n) == dave_addr
                and dave_addr not in chain.snapshot.recents.values())
    while not dave_ready():
        mint(chain, keys)
    blk, signer = mint(chain, keys)
    print("  block #%d sealed by %-6s  diff=%d (in-turn)  hash=%s"
          % (blk.number, names[signer], blk.difficulty, blk.hash()[:12]))
    assert signer == dave_addr

    rule("RESULT")
    print("  Final height : %d blocks" % chain.head.number)
    print("  Validators   : %d" % len(chain.snapshot.signers))
    print("  All seals verify and the chain links parent->child cleanly.")
    print("  PoA demonstrated: authority sealing, rejection, and governance.\n")


def main():
    parser = argparse.ArgumentParser(description="Clique-style PoA chain demo")
    parser.add_argument("--demo", action="store_true", help="run the demo (default)")
    parser.parse_args()
    demo()


if __name__ == "__main__":
    main()
