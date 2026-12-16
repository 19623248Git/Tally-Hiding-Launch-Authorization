"""Fast tests of the policy polynomial, without encryption."""

import pytest

from tally_hiding_launch_auth import PLAINTEXT_MODULUS as P
from tally_hiding_launch_auth import evaluate_plain, required_depth, threshold_coefficients, threshold_truth_table


@pytest.mark.parametrize("n", range(2, 16))
def test_polynomial_matches_rule_for_every_tally(n):
    for t in range(1, n + 1):
        coeffs = threshold_coefficients(n, t, P)
        assert len(coeffs) <= n + 1
        assert [evaluate_plain(coeffs, k, P) for k in range(n + 1)] == threshold_truth_table(n, t)


def test_invalid_threshold_rejected():
    with pytest.raises(ValueError):
        threshold_truth_table(3, 0)
    with pytest.raises(ValueError):
        threshold_truth_table(3, 4)


@pytest.mark.parametrize("n, depth", [(2, 2), (3, 3), (4, 3), (5, 4), (8, 4), (9, 5), (16, 5)])
def test_required_depth_is_logarithmic_plus_one(n, depth):
    assert required_depth(n) == depth
