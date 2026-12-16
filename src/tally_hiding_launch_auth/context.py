"""Crypto context: BFV parameters shared by every party.

Paper: Section IV (protocol design) and the parameter table in Section V.
"""

import math
from dataclasses import dataclass

from openfhe import (
    ADVANCEDSHE,
    FIXED_NOISE_MULTIPARTY,
    KEYSWITCH,
    LEVELEDSHE,
    MULTIPARTY,
    NOISE_FLOODING_MULTIPARTY,
    PKE,
    CCParamsBFVRNS,
    GenCryptoContext,
    HEStd_128_classic,
)

# Votes, tallies and the policy polynomial live in Z_p. p must be prime (so every
# function on {0..n} is a polynomial mod p) and p - 1 must be divisible by
# 2 * ring dimension (so BFV can pack values into SIMD slots). 65537 satisfies both.
PLAINTEXT_MODULUS = 65537

# Number of SIMD slots each ballot is copied into. The validity check uses fresh
# random weights in every slot, so more slots make cheating less likely to pass.
DEFAULT_CHECK_SLOTS = 4


def required_depth(n_officers: int) -> int:
    """Multiplicative depth to request from OpenFHE for a committee of n officers.

    * ceil(log2 n) levels for the powers x^2 ... x^n of the encrypted tally x. They
      are built with a square-and-multiply tree, so x^k needs ceil(log2 k)
      multiplications in sequence. (The original demo multiplied by x one step at a
      time, which needs n - 1 levels and silently failed for 7 or more officers.)
    * 1 more level for multiplying by plaintexts: the policy coefficients can be as
      large as p/2 = 32768, and the validity check's random weights differ per slot.
      Either grows the noise about as much as one ciphertext multiplication, and
      leaving this level out made 5- and 7-officer committees decrypt to garbage
      when noise flooding was off.
    The validity check itself (one multiplication, then one plaintext
    multiplication) fits inside this budget for every n >= 2.
    """
    return max(1, math.ceil(math.log2(n_officers))) + 1


@dataclass(frozen=True)
class ContextInfo:
    """Parameters worth reporting in the paper."""

    n_officers: int
    plaintext_modulus: int
    ring_dimension: int
    log2_ciphertext_modulus: int
    multiplicative_depth: int
    security_level: str
    noise_flooding: bool

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def make_context(n_officers: int, noise_flooding: bool = True):
    """Create the shared BFV crypto context for an authorization committee.

    noise_flooding=True adds large random noise to every partial decryption so the
    released shares do not leak information about officers' secret-key shares
    ("smudging"). It is required for security; turning it off is only useful to
    measure what it costs.
    """
    if n_officers < 2:
        raise ValueError("a committee needs at least two officers")
    depth = required_depth(n_officers)

    params = CCParamsBFVRNS()
    params.SetPlaintextModulus(PLAINTEXT_MODULUS)
    params.SetMultiplicativeDepth(depth)
    params.SetSecurityLevel(HEStd_128_classic)
    params.SetMultipartyMode(NOISE_FLOODING_MULTIPARTY if noise_flooding else FIXED_NOISE_MULTIPARTY)
    params.SetThresholdNumOfParties(n_officers)

    cc = GenCryptoContext(params)
    for feature in (PKE, KEYSWITCH, LEVELEDSHE, ADVANCEDSHE, MULTIPARTY):
        cc.Enable(feature)

    info = ContextInfo(
        n_officers=n_officers,
        plaintext_modulus=PLAINTEXT_MODULUS,
        ring_dimension=cc.GetRingDimension(),
        log2_ciphertext_modulus=int(cc.GetModulus()).bit_length(),
        multiplicative_depth=depth,
        security_level="128-bit (classical)",
        noise_flooding=noise_flooding,
    )
    return cc, info
