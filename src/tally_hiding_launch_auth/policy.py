"""The approval rule as a polynomial over Z_p (Section IV-C).

A rule such as "launch iff at least t of n officers approve" is a function of the
tally x in {0, ..., n}. Because p is prime, Lagrange interpolation gives a
polynomial f of degree <= n with f(k) equal to the rule's output for every k.
Evaluating f on the encrypted tally yields an encrypted 0 or 1, so the tally
itself is never decrypted.
"""

from __future__ import annotations


def threshold_truth_table(n_officers: int, threshold: int) -> list[int]:
    """Rule output for every possible tally 0..n."""
    if not 1 <= threshold <= n_officers:
        raise ValueError("threshold must be between 1 and the number of officers")
    return [1 if k >= threshold else 0 for k in range(n_officers + 1)]


def interpolate(values: list[int], p: int) -> list[int]:
    """Coefficients c_0..c_d (lowest first) of the polynomial with f(k) = values[k] mod p."""
    xs = range(len(values))
    coeffs = [0] * len(values)
    for i, xi in enumerate(xs):
        if values[i] % p == 0:
            continue
        basis = [1]  # running product of (x - xj), lowest degree first
        denominator = 1
        for xj in xs:
            if xj == xi:
                continue
            basis = [(lo - xj * hi) % p for lo, hi in zip([0] + basis, basis + [0])]
            denominator = denominator * (xi - xj) % p
        scale = values[i] * pow(denominator, -1, p) % p
        coeffs = [(c + scale * b) % p for c, b in zip(coeffs, basis)]
    return coeffs


def threshold_coefficients(n_officers: int, threshold: int, p: int) -> list[int]:
    return interpolate(threshold_truth_table(n_officers, threshold), p)


def evaluate_plain(coeffs: list[int], x: int, p: int) -> int:
    """Reference evaluation without encryption (used by the tests)."""
    result = 0
    for c in reversed(coeffs):  # Horner's rule
        result = (result * x + c) % p
    return result


# ----------------------------------------------------------------- encrypted
def encrypted_powers(cc, x, max_power: int) -> dict:
    """Return {k: Enc(x^k)} for k = 1..max_power with depth ceil(log2 k).

    x^k is computed as x^h * x^(k-h), where h is the largest power of two below k
    (or x^(k/2) squared when k is a power of two). Both factors have depth at most
    ceil(log2 k) - 1, so the product has depth ceil(log2 k).
    """
    powers = {1: x}
    for k in range(2, max_power + 1):
        h = 1 << (k.bit_length() - 1)
        if h == k:
            h = k // 2
        powers[k] = cc.EvalMult(powers[h], powers[k - h])
    return powers


def centered(value: int, p: int) -> int:
    """Representative of value mod p in (-p/2, p/2], which keeps plaintexts small."""
    value %= p
    return value - p if value > p // 2 else value


def constant_plaintexts(cc, coeffs: list[int], p: int) -> list:
    """Encode each coefficient as a plaintext with that value in every slot.

    A value repeated in all slots encodes to a constant polynomial, so multiplying
    by it adds very little noise. (OpenFHE's BFV has no ciphertext-times-integer
    operation, and a value placed in only a few slots encodes to a polynomial with
    large coefficients that eats noise budget.)
    """
    n_slots = cc.GetRingDimension()
    return [cc.MakePackedPlaintext([centered(c, p)] * n_slots) for c in coeffs]


def evaluate_encrypted(cc, x, coeff_plaintexts: list):
    """Enc(f(x)) given the polynomial's coefficients from constant_plaintexts()."""
    degree = len(coeff_plaintexts) - 1
    powers = encrypted_powers(cc, x, degree)
    result = cc.EvalSub(x, x)  # encryption of zero with the right shape
    for k in range(1, degree + 1):
        result = cc.EvalAdd(result, cc.EvalMult(powers[k], coeff_plaintexts[k]))
    return cc.EvalAdd(result, coeff_plaintexts[0])
