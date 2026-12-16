"""Measure setup, per-phase latency and message sizes for Section V.

    uv run benchmarks/run_benchmarks.py                       # default sweep, ~3 minutes
    uv run benchmarks/run_benchmarks.py --officers 3 5 --repeats 5

Variants:
  full         noise flooding + validity check (the secure configuration)
  no_check     noise flooding, no validity check (cost of the check)
  no_flooding  validity check, no noise flooding (cost of secure partial decryption)

Every number is the median over --repeats decision rounds with random honest votes.
Results go to results/benchmarks.csv.
"""

import argparse
import csv
import random
import statistics
import time
from pathlib import Path

from tally_hiding_launch_auth import AuthorizationSession

ROOT = Path(__file__).resolve().parents[1]

VARIANTS = {
    "full": dict(noise_flooding=True, validity_check=True),
    "no_check": dict(noise_flooding=True, validity_check=False),
    "no_flooding": dict(noise_flooding=False, validity_check=True),
}
PHASES = ["encrypt_per_officer", "evaluate", "partial_decrypt_per_officer", "combine", "total"]


def bench(n, variant, repeats, setup_repeats, rng):
    t = n // 2 + 1
    setups = []
    for _ in range(setup_repeats):
        start = time.perf_counter()
        session = AuthorizationSession(n, t, **VARIANTS[variant])
        setups.append(time.perf_counter() - start)

    samples = {phase: [] for phase in PHASES}
    for _ in range(repeats):
        votes = [rng.randint(0, 1) for _ in range(n)]
        decision = session.run(votes)
        expected = "LAUNCH" if sum(votes) >= t else "NO LAUNCH"
        assert decision.outcome == expected, (votes, decision)
        for phase in PHASES:
            samples[phase].append(decision.timings[phase])

    row = {"variant": variant, "officers": n, "threshold": t}
    row.update({k: v for k, v in session.info.as_dict().items() if k != "n_officers"})
    row["setup_s"] = statistics.median(setups)
    row.update({f"{phase}_s": statistics.median(values) for phase, values in samples.items()})
    row.update(session.message_sizes())
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--officers", type=int, nargs="+", default=[3, 5, 7, 9])
    parser.add_argument("--variants", nargs="+", default=list(VARIANTS), choices=list(VARIANTS))
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--setup-repeats", type=int, default=3)
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "benchmarks.csv")
    args = parser.parse_args()

    rng = random.Random(2026)
    rows = []
    for variant in args.variants:
        for n in args.officers:
            row = bench(n, variant, args.repeats, args.setup_repeats, rng)
            rows.append(row)
            print(f"{variant:<12} n={n}: setup {row['setup_s']:.2f}s, decision {row['total_s']:.3f}s, "
                  f"ring dim {row['ring_dimension']}, log2 q {row['log2_ciphertext_modulus']}", flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
