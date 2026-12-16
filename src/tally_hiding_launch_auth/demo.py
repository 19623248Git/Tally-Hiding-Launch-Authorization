"""Walk through the scenarios used in the paper.

    uv run tally-hiding-launch-auth                 # 3 officers, launch needs 2 approvals
    uv run tally-hiding-launch-auth -n 5 -t 3       # 5 officers, launch needs 3 approvals
    uv run tally-hiding-launch-auth --seed 42       # repeat the same vote order

The order of the votes (who approves, who cheats) is shuffled on every run.
"""

import argparse
import random

from .context import PLAINTEXT_MODULUS
from .policy import centered, evaluate_plain
from .protocol import AuthorizationSession


def show(label, decision):
    print(f"  {label:<44} -> {decision.outcome:<32} slots={decision.slot_values}  "
          f"[{decision.timings['total']:.2f}s]")


def shuffled(votes, rng):
    votes = list(votes)
    rng.shuffle(votes)
    return votes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-n", "--officers", type=int, default=3)
    parser.add_argument("-t", "--threshold", type=int, default=2, help="approvals needed to launch")
    parser.add_argument("--seed", type=int, help="seed for the vote order (default: a new one every run)")
    args = parser.parse_args()
    n, t = args.officers, args.threshold
    seed = args.seed if args.seed is not None else random.randrange(10_000)
    rng = random.Random(seed)

    print(f"Committee: {n} officers, launch needs at least {t} approvals (vote order seed {seed})\n")
    session = AuthorizationSession(n, t, recovery_threshold=t)
    for key, value in session.info.as_dict().items():
        print(f"  {key:<26} {value}")
    print(f"  setup time                 {sum(session.setup_timings.values()):.2f}s\n")

    print("1. Honest rounds: only LAUNCH / NO LAUNCH is ever decrypted")
    for approvals in (t, t - 1, n):
        votes = shuffled([1] * approvals + [0] * (n - approvals), rng)
        show(f"{approvals} of {n} approve {votes}", session.run(votes))

    print(f"\n2. A dishonest officer encrypts {t} instead of 0 or 1 (everyone else denies)")
    cheat = shuffled([t] + [0] * (n - 1), rng)
    unchecked = AuthorizationSession(n, t, validity_check=False)
    show(f"without validity check {cheat}", unchecked.run(cheat))
    show(f"with validity check    {cheat}", session.run(cheat))

    print("\n3. Everyone else approves, but one officer encrypts 2 instead of 1")
    overvote = shuffled([2] + [1] * (n - 1), rng)
    show(f"without validity check {overvote}", unchecked.run(overvote))
    show(f"with validity check    {overvote}", session.run(overvote))
    tally = n + 1
    value = centered(evaluate_plain(session.coeffs, tally, PLAINTEXT_MODULUS), PLAINTEXT_MODULUS)
    if value in (0, 1):
        effect = "which looks like a normal decision"
    else:
        effect = f"which is not a decision and gives away that the tally was {tally}"
    print(f"  (the tally {tally} is outside 0..{n}, so without the check the policy outputs "
          f"f({tally}) = {value}, {effect})")

    print(f"\n4. Officer {n} is offline at decryption time")
    votes = shuffled([1] * t + [0] * (n - t), rng)
    show(f"officer {n} rebuilt from {t} backup shares", session.run(votes, offline={n}))
    print(f"  (the rebuilt key share of officer {n} now exists in one place: see Section VI)")

    print("\nMessage sizes (bytes):")
    for key, value in session.message_sizes().items():
        print(f"  {key:<26} {value:,}")


if __name__ == "__main__":
    main()
