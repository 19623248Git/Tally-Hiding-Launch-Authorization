"""Homomorphic ballot-validity check (Section III-E; analysis in Section V-A).

For a vote v in Z_p (p prime), v * (v - 1) = 0 exactly when v is 0 or 1. After all
ballots are fixed, the coordinator picks fresh random weights r_{i,s} in every
slot s and adds

    sum_i  r_{i,s} * v_i * (v_i - 1)

to the policy output. Honest ballots add 0, so every slot decrypts to the same 0 or
1. An invalid ballot adds a random-looking value instead, so the slots stop being
a clean, consistent 0 or 1 and the session aborts.

Limits (discussed in the paper):
  * it detects cheating but cannot say who cheated;
  * one slot is fooled with probability about 2/p, so S slots give about (2/p)^S;
  * the weights must be unknown to officers until every ballot is cast (here the
    coordinator samples them; a real system would use jointly generated randomness);
  * it does not stop an officer from sending a false partial decryption.
"""

from __future__ import annotations

import secrets

from .context import PLAINTEXT_MODULUS


def validity_term(cc, ballots, slots: int, rng=None):
    rng = rng or secrets.SystemRandom()
    ones = cc.MakePackedPlaintext([1] * slots)
    total = None
    for ballot in ballots:
        zero_if_valid = cc.EvalMult(ballot, cc.EvalSub(ballot, ones))
        weights = cc.MakePackedPlaintext([rng.randrange(1, PLAINTEXT_MODULUS) for _ in range(slots)])
        weighted = cc.EvalMult(zero_if_valid, weights)
        total = weighted if total is None else cc.EvalAdd(total, weighted)
    return total


LAUNCH = "LAUNCH"
NO_LAUNCH = "NO LAUNCH"
ABORT = "ABORT (invalid ballot detected)"


def interpret(slot_values: list[int]) -> str:
    """Turn the decrypted slots into a decision."""
    if all(v == 1 for v in slot_values):
        return LAUNCH
    if all(v == 0 for v in slot_values):
        return NO_LAUNCH
    return ABORT
