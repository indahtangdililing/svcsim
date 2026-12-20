# Experiment Plan

All experiments are pure software and use seeded RNGs (`--seed 13523047`), so every run can be reproduced.
Run everything: `python run_experiments.py --trials 1000` (takes about 2.5 min on a laptop).

## Configurations
| Label | Record on card | Verification at terminal |
|---|---|---|
| L0 | balance (4 B) | none |
| L1 | balance ‖ tag (4+8 B) | MAC with K_card = KDF(master, "CARD-MAC", UID) |
| L2-noref (ablation) | balance ‖ ctr ‖ tag (4+4+8 B) | MAC only; counter is not compared with any reference |
| L2 | same as L2-noref | MAC + check ctr ≥ ref[UID] (online/backend reference) |
| L2+CR | same + secret key in secure element | L2 + 8-byte nonce challenge-response |

Defaults: HMAC-SHA256, 64-bit tag, top-up tokens MAC-ed with K_topup = KDF(master, "TOPUP", UID); at L2 each token is bound to the card's current counter.

## Attacker model
The attacker has physical access and a generic reader/writer. They can read, dump, edit, and restore card memory, set a clone's UID, and capture top-up tokens. They do not have the master key, any K_card, or SAM access (side channels are out of scope and are covered in the discussion).

## E1 — Attack × level matrix (main result)
- 5 configs × {A1 forgery, A2 rollback, A3 top-up replay, A4a record transplant, A4b full clone, A5 single 32-bit tag guess, Honest control}, with **1000 trials** each. Each trial uses a fresh card, a random UID, a random balance, and 1–5 legitimate transactions beforehand.
- Metrics: online detection rate with a Wilson 95% CI; backend (post-hoc reconciliation) flag rate; mean illegitimate gain; and the false-reject rate from the Honest column.
- For A4b, the harness also records which device was rejected (clone or genuine card) in `results/e1_clone.md`.
- Hypothesis: L1 blocks A1, A4a, and A5, but **not A2 or A3**. L2-noref adds A3 (the token is bound to the counter) but still misses A2. L2 blocks A2. For A4b, L2 detects the anomaly but rejects the *genuine* card, while L2+CR rejects the clone.

## E2 — Truncated-tag brute force
- L1 with tag lengths t ∈ {8, 16, 24, 32} bits and **100 000 online guesses** per t.
- Metrics: empirical acceptance probability vs 2^-t, expected number of attempts, and simulated time per attempt.

## E3 — Why counters need a trusted reference (offline network)
- L2 with a **per-terminal** counter cache, M ∈ {1, 3, 10} terminals, sync period S ∈ {1, 10, 50, 200, never} global transactions, and a gap of 0–100 transactions between the last spend and the rollback.
- Two attacker types: *random* (restores at any terminal) and *adaptive* (restores at a terminal that did not see the post-dump spends).
- **1000 trials** per cell. Metric: rollback detection rate.

## E4 — Tearing (residual risk / false rejects)
- Honest users only: 1000 cards × 50 debits, with a torn write (card removed mid-write) in 2% of writes.
- L0, L1, L2-local, and L2-local+AT (dual-slot anti-tearing).
- Metrics: false-reject rate, % of cards "bricked", and % of cards with silent balance corruption.

## E5 — Overhead
- 5000 honest debits per config (L0, L1, L1/cmac, L2, L2/cmac, L2+CR, L2+AT).
- Metrics: mean, p50, and p95 time per transaction (µs, Python; compare only relative to each other), plus record bytes, card memory bytes, auth bytes, and top-up token bytes.

## Placeholders in the paper ↔ output files
| Placeholder | File |
|---|---|
| `[RESULT: E1 ...]` | results/e1_matrix.md, e1_main.csv, e1_clone.md |
| `[RESULT: E2 ...]` | results/e2_truncation.md |
| `[RESULT: E3 ...]` | results/e3_sync.md |
| `[RESULT: E4 ...]` | results/e4_tearing.md |
| `[RESULT: E5 ...]` | results/e5_overhead.md |

## Figures
`python scripts/make_figures.py` turns the CSV files into `docs/figures/fig_e1_matrix.png` … `fig_e5_overhead.png`.
UML diagrams are rendered from `docs/uml/*.puml` (see README).
