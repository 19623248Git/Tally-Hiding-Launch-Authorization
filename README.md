# Tally-Hiding Launch Authorization with Threshold FHE

A committee of *n* officers decides whether to launch. Each officer encrypts a vote
(1 = approve, 0 = deny) under a jointly generated key. A coordinator that holds
no secrets evaluates the rule "at least *t* approvals" on the encrypted votes, and
the officers jointly decrypt **only the final LAUNCH / NO LAUNCH decision**. The
individual votes and the vote count are never decrypted.

Built on the threshold BFV scheme in [OpenFHE](https://github.com/openfheorg/openfhe-development).

## Repository layout

```
tally-hiding-launch-auth/
├── README.md
├── pyproject.toml                    uv project: dependencies, entry point, pytest configuration
├── uv.lock
├── src/tally_hiding_launch_auth/     the protocol
│   ├── context.py                    BFV parameters and the depth formula
│   ├── officer.py                    an officer: holds its secret-key share, votes, partially decrypts
│   ├── keys.py                       joint key generation; Shamir backup and recovery of key shares
│   ├── policy.py                     the approval rule as a polynomial over Z_p (plain and encrypted)
│   ├── validity.py                   homomorphic check that every ballot is 0 or 1
│   ├── protocol.py                   AuthorizationSession: the coordinator running a decision round
│   └── demo.py                       `uv run tally-hiding-launch-auth`: honest rounds, cheating officers, an offline officer
├── tests/
│   ├── test_policy.py                fast checks of the polynomial (no encryption)
│   └── test_encrypted.py             end-to-end checks with real encryption (~40 s)
├── benchmarks/
│   ├── run_benchmarks.py             timings and message sizes -> results/benchmarks.csv
│   └── plot_results.py               IEEE single-column figures -> results/figures/
└── results/
    ├── benchmarks.csv                measured on a 2-core Intel Xeon 2.1 GHz cloud VM
    └── figures/                      fig_latency_breakdown.{pdf,png}, fig_security_cost.{pdf,png}
```

## Setup

Requires [uv](https://docs.astral.sh/uv/) on **Linux x86_64 with glibc ≥ 2.39**
(Ubuntu 24.04 or newer). On Windows, use WSL2 with Ubuntu 24.04.

The project is pinned to **Python 3.13**, because that is the only version OpenFHE
publishes a correctly tagged wheel for (`openfhe 1.6.1.1.24.4`). uv downloads
Python 3.13 by itself if it is not installed.

```bash
uv sync          # creates .venv with Python 3.13, openfhe, pytest and matplotlib
```

## Running it

```bash
uv run tally-hiding-launch-auth                 # 3 officers, launch needs 2 approvals
uv run tally-hiding-launch-auth -n 5 -t 3       # any committee size and threshold
uv run tally-hiding-launch-auth --seed 42       # votes are shuffled every run; a seed repeats the order
uv run pytest                                   # 37 tests, about 40 seconds
uv run benchmarks/run_benchmarks.py             # about 3 minutes; rewrites results/benchmarks.csv
uv run benchmarks/plot_results.py               # redraws results/figures/
```

## How a decision round works

| Step | Code | Paper |
|---|---|---|
| 1. Officers jointly create the public key and the multiplication key; each keeps only its own secret share. Optionally, each Shamir-shares its key share with the others as a backup. | `keys.joint_keygen`, `keys.distribute_backup_shares` | IV-A |
| 2. Each officer encrypts its vote, copied into 4 SIMD slots. | `Officer.cast_ballot` | IV-B |
| 3. The coordinator adds the ballots into an encrypted tally *x* and evaluates the polynomial *f* with *f(k)* = 1 iff *k* ≥ *t*, for *k* = 0..*n* (Lagrange interpolation mod *p* = 65537). | `policy.threshold_coefficients`, `policy.evaluate_encrypted` | IV-C |
| 4. The coordinator adds Σᵢ rᵢ·vᵢ(vᵢ−1) with fresh random weights per slot. Valid ballots add 0; an invalid ballot makes the slots inconsistent, so the round aborts. | `validity.validity_term` | VI-A |
| 5. Every officer releases a partial decryption of the result only, with noise flooding; the coordinator combines them. | `Officer.partial_decrypt`, `AuthorizationSession.combine` | IV-D |
| 6. If an officer is offline, *t* others hand over their backup shares and the missing key share is rebuilt **in one place**. | `keys.recover_key_share` | VI-B |

## Results (from `results/benchmarks.csv`)

Median of 10 rounds; everything runs sequentially in one process, so network delay is not included.

| Officers *n* | Threshold *t* | Ring dim. | log₂ *q* | Depth | Setup (s) | Decision, secure (s) | Without validity check (s) | Without noise flooding (s) | Ballot size (MB) |
|---|---|---|---|---|---|---|---|---|---|
| 3 | 2 | 16384 | 300 | 3 | 0.29 | 0.29 | 0.11 | 0.13 | 1.31 |
| 5 | 3 | 16384 | 360 | 4 | 0.55 | 0.60 | 0.28 | 0.39 | 1.57 |
| 7 | 4 | 16384 | 360 | 4 | 0.60 | 0.86 | 0.41 | 0.61 | 1.57 |
| 9 | 5 | 16384 | 360 | 5 | 0.79 | 0.99 | 0.55 | 0.80 | 1.57 |

All parameters target 128-bit classical security. For *n* ≥ 5, a partial decryption
is 0.79 MB and the joint multiplication key is 9.4 MB. Without noise flooding, the
3-officer committee fits in ring dimension 8192 (ballot 0.39 MB).

What the numbers say:
- A full decision stays under one second for up to 9 officers.
- Evaluating the rule dominates the time. The validity check makes a decision 1.8–2.6× slower, because it needs one extra ciphertext multiplication per ballot.
- Noise flooding, which keeps partial decryptions from leaking key information, makes the ciphertext modulus larger. It costs 24–54 % more time for 5–9 officers and 2.2× for 3 officers, where it also doubles the ring dimension.

## Changes from the first demo

1. **Depth bug fixed.** The first demo used a fixed depth of 2 and multiplied by *x* one step at a time, so 7 or more officers silently decrypted to garbage. Powers are now built with a square-and-multiply tree, and the depth is set from *n* (`context.required_depth`).
2. **Plaintext-multiplication budget.** Multiplying by the policy coefficients, which can be as large as ±32768, also uses up noise budget. Without an extra level, 5- and 7-officer committees failed whenever noise flooding was off. Coefficients are now encoded as constant polynomials, and the depth includes one extra level for this (see `context.required_depth`; regression test `test_smallest_noise_budget_still_correct`).
3. **Correctness tests:** every vote total for 3, 5, 7 and 9 officers is compared with the rule computed without encryption.
4. **Benchmarks:** per-phase timing, message sizes, and the cost of each security feature.
5. **Ballot validity check** that detects a cheating officer without zero-knowledge proofs.
6. **Officers as separate objects**, so in the code each secret-key share stays with its officer, and key-share backups are made at setup time.

## Limitations (discuss in Section VII)

- **Not for real use.** All parties run in one process, and nothing is sent over a network.
- **The coordinator picks the validity weights.** A real system needs jointly generated randomness that is revealed only after every ballot is cast.
- **The validity check detects cheating but cannot identify the cheater.** It also does not stop an officer from submitting a false partial decryption; that still needs zero-knowledge proofs or verifiable decryption.
- **Key recovery creates a single point of failure.** It rebuilds an absent officer's key share on one machine, which can then act as that officer in every later round.
- **Key generation assumes every officer follows the protocol.**
- **Security rests on Ring-LWE,** a structured-lattice assumption (see the December 2026 discussion of structured lattices).
