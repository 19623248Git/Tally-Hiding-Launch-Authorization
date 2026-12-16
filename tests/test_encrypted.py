"""End-to-end tests with real encryption (slower: about a minute in total)."""

import random

import pytest

from tally_hiding_launch_auth import ABORT, LAUNCH, NO_LAUNCH, AuthorizationSession

COMMITTEES = [(3, 2), (5, 3), (7, 4), (9, 5)]


@pytest.fixture(scope="module", params=COMMITTEES, ids=lambda c: f"{c[1]}-of-{c[0]}")
def session(request):
    n, t = request.param
    return AuthorizationSession(n, t, recovery_threshold=t)


def test_every_tally_gives_the_right_decision(session):
    """Regression test for the depth bug: 7 and 9 officers used to decrypt to garbage."""
    n, t = session.n, session.threshold
    rng = random.Random(n)
    for approvals in range(n + 1):
        votes = [1] * approvals + [0] * (n - approvals)
        rng.shuffle(votes)
        decision = session.run(votes)
        assert decision.outcome == (LAUNCH if approvals >= t else NO_LAUNCH), votes


@pytest.mark.parametrize("bad_vote", [2, -1, 3, 65536, 12345])
def test_invalid_ballot_aborts(bad_vote):
    session = AuthorizationSession(3, 2)
    assert session.run([bad_vote, 0, 0]).outcome == ABORT
    assert session.run([1, bad_vote, 1]).outcome == ABORT


def test_without_check_a_cheater_forces_launch():
    """Documents the attack from Section VI: one invalid ballot is enough."""
    session = AuthorizationSession(3, 2, validity_check=False)
    assert session.run([2, 0, 0]).outcome == LAUNCH


@pytest.mark.parametrize("offline", [{1}, {3}])
def test_offline_officer_is_recovered(offline):
    session = AuthorizationSession(3, 2, recovery_threshold=2)
    assert session.run([1, 1, 0], offline=offline).outcome == LAUNCH
    assert session.run([1, 0, 0], offline=offline).outcome == NO_LAUNCH


def test_offline_without_backups_fails():
    session = AuthorizationSession(3, 2)
    with pytest.raises(RuntimeError):
        session.run([1, 1, 0], offline={2})


@pytest.mark.parametrize("n, t", [(5, 3), (7, 4)])
def test_smallest_noise_budget_still_correct(n, t):
    """Regression test: without noise flooding the parameters are smallest, and before
    the extra plaintext-multiplication level these committees decrypted to garbage."""
    session = AuthorizationSession(n, t, noise_flooding=False, validity_check=False)
    for approvals in range(n + 1):
        votes = [1] * approvals + [0] * (n - approvals)
        assert session.run(votes).outcome == (LAUNCH if approvals >= t else NO_LAUNCH)
