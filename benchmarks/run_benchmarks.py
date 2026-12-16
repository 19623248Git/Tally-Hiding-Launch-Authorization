"""Measure parameters, message sizes and per-phase timings (Table I in Section IV-B).

    uv run benchmarks/run_benchmarks.py                       # default sweep, single-threaded
    uv run benchmarks/run_benchmarks.py --threads 4           # let OpenFHE use 4 cores
    uv run benchmarks/run_benchmarks.py --officers 3 5 --repeats 5

The parameter and message-size columns do not depend on the machine. The timing
columns do, so read the note on threads below before comparing them.

Threads: OpenFHE parallelizes with OpenMP and by default uses every core. Timings then
depend on how well each parameter set happens to parallelize and on whatever else the
machine is doing, which can make 7 officers look slower than 9. The default is one
thread: it is stable and reproducible, and models one officer's device. Close other
programs and keep a laptop plugged in while measuring.

Variants:
  full         noise flooding + validity check (the secure configuration)
  no_check     noise flooding, no validity check (cost of the check)
  no_flooding  validity check, no noise flooding (cost of secure partial decryption)

Configurations run in a shuffled order so slow drift (heat, background jobs) does not
always hit the same configuration. Every timing is the median over --repeats rounds
with random honest votes; the spread (interquartile range) of the total is recorded too.
Results go to results/benchmarks.csv.
"""

import argparse
import csv
import os
import platform
import random
import statistics
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = {
    "full": dict(noise_flooding=True, validity_check=True),
    "no_check": dict(noise_flooding=True, validity_check=False),
    "no_flooding": dict(noise_flooding=False, validity_check=True),
}
PHASES = ["encrypt_per_officer", "evaluate", "partial_decrypt_per_officer", "combine", "total"]


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def bench(session_cls, n, variant, repeats, setup_repeats, rng):
    t = n // 2 + 1
    setups = []
    for _ in range(setup_repeats):
        start = time.perf_counter()
        session = session_cls(n, t, **VARIANTS[variant])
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
    q1, _, q3 = statistics.quantiles(samples["total"], n=4)
    row["total_iqr_s"] = q3 - q1
    row.update(session.message_sizes())
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--officers", type=int, nargs="+", default=[3, 5, 7, 9])
    parser.add_argument("--variants", nargs="+", default=list(VARIANTS), choices=list(VARIANTS))
    parser.add_argument("--repeats", type=int, default=15)
    parser.add_argument("--setup-repeats", type=int, default=3)
    parser.add_argument("--threads", type=int, default=1, help="OpenMP threads for OpenFHE (default 1)")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "benchmarks.csv")
    args = parser.parse_args()

    # OpenMP reads this when OpenFHE starts, so it must be set before the import.
    os.environ["OMP_NUM_THREADS"] = str(args.threads)
    from tally_hiding_launch_auth import AuthorizationSession

    rng = random.Random(2026)
    jobs = [(variant, n) for variant in args.variants for n in args.officers]
    rng.shuffle(jobs)
    machine = {"threads": args.threads, "cpu": cpu_name(), "logical_cores": os.cpu_count()}
    print(f"{machine['cpu']}, {machine['logical_cores']} logical cores, using {args.threads} thread(s)")

    rows = []
    for variant, n in jobs:
        row = bench(AuthorizationSession, n, variant, args.repeats, args.setup_repeats, rng)
        row.update(machine)
        rows.append(row)
        print(f"{variant:<12} n={n}: setup {row['setup_s']:.2f}s, decision {row['total_s']:.3f}s "
              f"(IQR {row['total_iqr_s']:.3f}s)", flush=True)

    order = {v: i for i, v in enumerate(VARIANTS)}
    rows.sort(key=lambda r: (order[r["variant"]], r["officers"]))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
