"""Walk through the scenarios used in the paper.

    uv run tally-hiding-launch-auth                 # 3 officers, launch needs 2 approvals
    uv run tally-hiding-launch-auth -n 5 -t 3       # 5 officers, launch needs 3 approvals
"""

import argparse

from .protocol import AuthorizationSession


def show(label, decision):
    print(f"  {label:<44} -> {decision.outcome:<32} slots={decision.slot_values}  "
          f"[{decision.timings['total']:.2f}s]")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-n", "--officers", type=int, default=3)
    parser.add_argument("-t", "--threshold", type=int, default=2, help="approvals needed to launch")
    args = parser.parse_args()
    n, t = args.officers, args.threshold

    print(f"Committee: {n} officers, launch needs at least {t} approvals\n")
    session = AuthorizationSession(n, t, recovery_threshold=t)
    for key, value in session.info.as_dict().items():
        print(f"  {key:<26} {value}")
    print(f"  setup time                 {sum(session.setup_timings.values()):.2f}s\n")

    print("1. Honest rounds: only LAUNCH / NO LAUNCH is ever decrypted")
    for approvals in (t, t - 1, n):
        votes = [1] * approvals + [0] * (n - approvals)
        show(f"{approvals} of {n} approve {votes}", session.run(votes))

    print(f"\n2. A dishonest officer encrypts {t} instead of 0 or 1 (everyone else denies)")
    cheat = [t] + [0] * (n - 1)
    unchecked = AuthorizationSession(n, t, validity_check=False)
    show(f"without validity check {cheat}", unchecked.run(cheat))
    show(f"with validity check    {cheat}", session.run(cheat))

    print(f"\n3. Officer {n} is offline at decryption time")
    votes = [1] * t + [0] * (n - t)
    show(f"officer {n} rebuilt from {t} backup shares", session.run(votes, offline={n}))
    print(f"  (the rebuilt key share of officer {n} now exists in one place: see Section VI)")

    print("\nMessage sizes (bytes):")
    for key, value in session.message_sizes().items():
        print(f"  {key:<26} {value:,}")


if __name__ == "__main__":
    main()
