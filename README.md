# svcsim: Replay and Rollback Attacks on Offline Stored-Value Cards

Pure-software simulation for the IF4020 Kriptografi paper *"Simulation of Replay and Rollback Attacks on Offline Stored-Value Cards with MAC- and Counter-Based Balance Protection"* (Indah Novita Tangdililing, 13523047, ITB).
It compares three protection levels for the balance record on an offline card against forgery, rollback, top-up replay, cloning, and truncated-tag guessing.
No NFC hardware is needed.

> This is a generalized model inspired by public research.
> It does **not** describe the protocol of any real bank, issuer, or card product.

## Quick start

```bash
python -m pip install -r requirements.txt
python -m pytest -q                                   # sanity tests (incl. RFC 4493 CMAC vector)
python run_experiments.py --trials 1000 --seed 13523047   # ~2.5 min, writes results/
python scripts/make_figures.py                        # plots results/ into docs/figures/
```

Options for `run_experiments.py`: `--seed`, `--out`, `--trials`, `--e2-attempts`, `--e5-n`, `--only 1,3`.
Every run is seeded, so the same seed reproduces every table exactly.

## Protection levels

| Label | Record on card | Terminal check |
|---|---|---|
| L0 | `balance` (4 B) | none |
| L1 | `balance ‖ tag` (4+8 B) | MAC with `K_card = KDF(MK, "CARD-MAC", UID)` |
| L2-noref | `balance ‖ ctr ‖ tag` (4+4+8 B) | MAC only (ablation, counter not compared) |
| L2 | same as L2-noref | MAC and `ctr ≥ ref[UID]` (trusted reference) |
| L2+CR | same, plus `K_auth` in a secure element | L2 and 8-byte challenge-response |

```
L1: balance[4] | MAC_Kcard("L1"|UID|balance)[t/8]
L2: balance[4] | ctr[4] | MAC_Kcard("L2"|UID|balance|ctr)[t/8]
K_card = KDF_SP800-108(master, "CARD-MAC", UID)      MAC = HMAC-SHA256 or AES-CMAC, t = 64
```

![Deployment view](docs/figures/uml_deployment.png)

## Main results (n = 1000 per cell)

Online detection rate (%). The Honest column is the false-reject rate.

| Level | A1 forgery | A2 rollback | A3 top-up replay | A4a transplant | A4b full clone | A5 tag guess (t=32) | Honest |
|---|---|---|---|---|---|---|---|
| L0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L1 | 100 | **0** | **0** | 100 | 0 | 100 | 0 |
| L2-noref | 100 | **0** | 100 | 100 | 0 | 100 | 0 |
| L2 | 100 | 100 | 100 | 100 | 100* | 100 | 0 |
| L2+CR | 100 | 100 | 100 | 100 | 100 | 100 | 0 |

\* At L2 the *genuine* card is the one rejected in 100% of A4b trials; at L2+CR the clone is rejected (`results/e1_clone.md`).

Key findings:

- A MAC gives integrity but not freshness: L1 accepts every rollback and every replayed top-up.
- A counter stops rollback only when the verifier holds a fresh reference. With 10 offline terminals that never synchronize, an adaptive attacker evades detection in 100% of trials (E3).
- Binding top-up tokens to the card counter stops token replay even without a reference.
- Without anti-tearing, a torn write bricks 53–60% of honest cards at L1/L2; a dual-slot record fixes this (E4).

| | |
|---|---|
| ![E1](docs/figures/fig_e1_matrix.png) | ![E3](docs/figures/fig_e3_sync.png) |
| ![E2](docs/figures/fig_e2_truncation.png) | ![E4](docs/figures/fig_e4_tearing.png) |

Full tables are in [`results/`](results/) and the experiment plan is in [`EXPERIMENTS.md`](EXPERIMENTS.md).

## Repository layout

```
svcsim/               simulator package
  primitives.py       HMAC-SHA256, AES-CMAC, truncated tags, SP 800-108 counter-mode KDF
  model.py            Config (L0/L1/L2), record codec, SAM, Card, TopUpToken, Terminal, Backend
  attacks.py          attacker scenarios A1-A5 and the honest control
run_experiments.py    experiments E1-E5 -> results/*.csv, results/*.md
scripts/
  make_figures.py     charts from results/ -> docs/figures/fig_*.png
docs/
  uml/*.puml          PlantUML sources (deployment, class, sequence, activity)
  figures/            rendered charts and UML diagrams
  figures/external/   third-party images with licenses (see CREDITS.md)
results/              output of the reference run (seed 13523047)
tests/                pytest sanity tests
```

## Rendering the UML diagrams

The PNGs in `docs/figures/` are already rendered.
To regenerate them, install Java and download `plantuml.jar` from <https://plantuml.com/download>, then run:

```bash
cd docs/uml
java -jar plantuml.jar -tpng -Sdpi=200 -o ../figures uml_*.puml
```

## Reference environment

Intel Core i7-1165G7, 16 GB RAM, Windows 11 Pro, Python 3.12.10, cryptography 50.0.1, matplotlib 3.10.3.
Timing numbers (E5) come from Python and are only meaningful relative to each other.
