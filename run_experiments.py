"""Experiment harness. Usage:
    python run_experiments.py --trials 1000 --seed 13523047 --out results
Writes CSV + Markdown tables to the output directory.
"""
from __future__ import annotations

import argparse
import csv
import math
import random
import statistics
import time
from dataclasses import replace
from pathlib import Path

from svcsim.attacks import ATTACKS, World, a5_truncation, honest
from svcsim.model import Codec, Config, TopUpToken

MAIN_CONFIGS = [
    Config("L0"),
    Config("L1"),
    Config("L2", reference="none"),            # ablation: counter without reference
    Config("L2", reference="synced"),
    Config("L2", reference="synced", challenge=True),
]


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{100*k/n:.1f}% [{100*lo:.1f}, {100*hi:.1f}]"


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def write_md(path, rows, title):
    cols = list(rows[0])
    lines = [f"### {title}", "", "| " + " | ".join(cols) + " |",
             "|" + "---|" * len(cols)]
    lines += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    Path(path).write_text("\n".join(lines) + "\n")


# --------------------------------------------------------------------------- #
def e1_main(trials, seed, out):
    """E1: attack x protection level -> online / backend detection, gain."""
    rows, matrix, clone_rows = [], [], []
    for cfg in MAIN_CONFIGS:
        mrow = {"level": cfg.label}
        scen = dict(ATTACKS)
        scen["Honest (false reject)"] = honest
        for name, fn in scen.items():
            c = cfg
            if name.startswith("A5") and cfg.level != "L0":
                c = replace(cfg, tag_bits=32)
            rng = random.Random(f"{seed}-{cfg.label}-{name}")
            on = be = gain = 0
            who = {"clone": 0, "genuine": 0}
            for _ in range(trials):
                o = fn(World(c, rng))
                on += o.online
                be += o.backend
                gain += o.gained
                if o.who:
                    who[o.who] += 1
            if name.startswith("A4b"):
                clone_rows.append({"level": cfg.label, "trials": trials,
                                   "clone_rejected": pct(who["clone"], trials),
                                   "genuine_rejected": pct(who["genuine"], trials),
                                   "both_accepted": pct(trials - on, trials)})
            rows.append({"level": cfg.label, "scenario": name, "trials": trials,
                         "online_detected": on, "online_rate": round(on / trials, 4),
                         "online_ci95": pct(on, trials),
                         "backend_flagged": be, "backend_rate": round(be / trials, 4),
                         "mean_illegit_gain": round(gain / trials, 1)})
            mrow[name] = f"{100*on/trials:.1f}"
        matrix.append(mrow)
    write_csv(out / "e1_main.csv", rows)
    write_md(out / "e1_matrix.md", matrix,
             "E1 online detection rate (%) - attack x level (Honest column = false-reject rate)")
    write_md(out / "e1_main.md", rows, "E1 detail")
    write_csv(out / "e1_clone.csv", clone_rows)
    write_md(out / "e1_clone.md", clone_rows, "E1 A4b full clone - which device is rejected")
    return matrix


def e2_truncation(attempts, seed, out):
    """E2: forgery acceptance vs tag length (each attempt = 1 online guess)."""
    rows = []
    for t in (8, 16, 24, 32):
        cfg = Config("L1", tag_bits=t)
        rng = random.Random(f"{seed}-e2-{t}")
        acc, t0 = 0, time.perf_counter()
        for _ in range(attempts):
            acc += a5_truncation(World(cfg, rng)).gained > 0
        dt = (time.perf_counter() - t0) / attempts
        lo, hi = wilson(acc, attempts)
        rows.append({"tag_bits": t, "attempts": attempts, "accepted": acc,
                     "empirical_p": f"{acc/attempts:.3e}", "ci95": f"[{lo:.2e}, {hi:.2e}]",
                     "theoretical_p": f"{2**-t:.3e}",
                     "expected_attempts": 2 ** t,
                     "sim_us_per_attempt": round(dt * 1e6, 1)})
    write_csv(out / "e2_truncation.csv", rows)
    write_md(out / "e2_truncation.md", rows, "E2 truncated-tag guessing")
    return rows


def e3_sync(trials, seed, out, n_terms=(1, 3, 10), periods=(1, 10, 50, 200, None),
            gap_max=100):
    """E3: L2 rollback detection when the counter reference is per-terminal and
    synchronised with the backend every `period` global transactions."""
    rows = []
    cfg = Config("L2", reference="local")
    for M in n_terms:
        for S in periods:
            for strat in ("random", "adaptive"):
                if M == 1 and strat == "adaptive":
                    continue
                rng = random.Random(f"{seed}-e3-{M}-{S}-{strat}")
                det = 0
                for _ in range(trials):
                    w = World(cfg, rng, M)
                    clock = 0

                    def step():
                        nonlocal clock
                        clock += 1
                        if S and clock % S == 0:
                            w.sync_all()
                    card = w.issue()
                    for _ in range(rng.randint(1, 5)):
                        rng.choice(w.terms).debit(card, rng.randint(100, 2_000)); step()
                    dump, used = card.dump(), set()
                    for _ in range(rng.randint(1, 3)):
                        i = rng.randrange(M)
                        w.terms[i].debit(card, rng.randint(100, 2_000)); used.add(i); step()
                    for _ in range(rng.randint(0, gap_max)):
                        step()                       # background traffic / time
                    cand = list(range(M))
                    if strat == "adaptive" and len(used) < M:
                        cand = [i for i in cand if i not in used]
                    card.restore(dump)
                    det += w.terms[rng.choice(cand)].debit(card, 100).security_reject
                rows.append({"terminals": M, "sync_period": S or "never",
                             "attacker": strat, "trials": trials,
                             "rollback_detected": det, "rate_ci95": pct(det, trials)})
    write_csv(out / "e3_sync.csv", rows)
    write_md(out / "e3_sync.md", rows, "E3 L2 rollback detection vs reference sync")
    return rows


def e4_tearing(cards, seed, out, p_tear=0.02, txns=50):
    """E4: honest use with random card tearing during writes."""
    rows = []
    cfgs = [Config("L0"), Config("L1"), Config("L2", reference="local"),
            Config("L2", reference="local", anti_tearing=True)]
    for cfg in cfgs:
        rng = random.Random(f"{seed}-e4-{cfg.label}")
        attempts = false_rej = tears = bricked = silent = 0
        for _ in range(cards):
            w = World(cfg, rng)
            card = w.issue(1_000_000, 2_000_000)
            expected, dead = w.state(card)[0], False
            for _ in range(txns):
                a = rng.randint(100, 2_000)
                tear = rng.randint(1, w.term.codec.record_len - 1) if rng.random() < p_tear else None
                r = w.term.debit(card, a, tear_at=tear)
                attempts += 1
                if r.ok:
                    expected -= a
                elif r.reason == "tear":
                    tears += 1
                elif r.security_reject:
                    false_rej += 1
                    dead = True
            bricked += dead
            st = w.state(card)
            silent += (st is not None and st[0] != expected)
        rows.append({"level": cfg.label, "cards": cards, "txns_per_card": txns,
                     "p_tear": p_tear, "torn_writes": tears,
                     "false_reject_rate": f"{false_rej/attempts:.4f}",
                     "cards_bricked": pct(bricked, cards),
                     "silent_balance_corruption": pct(silent, cards)})
    write_csv(out / "e4_tearing.csv", rows)
    write_md(out / "e4_tearing.md", rows, "E4 tearing (honest users)")
    return rows


def e5_overhead(n, seed, out):
    """E5: time and byte overhead per honest debit transaction."""
    rows = []
    cfgs = [Config("L0"), Config("L1"), Config("L1", mac_alg="cmac"),
            Config("L2", reference="local"), Config("L2", reference="local", mac_alg="cmac"),
            Config("L2", reference="local", challenge=True),
            Config("L2", reference="local", anti_tearing=True)]
    for cfg in cfgs:
        rng = random.Random(f"{seed}-e5-{cfg.label}")
        w = World(cfg, rng)
        card = w.backend.issue_card(4_000_000_000)
        for _ in range(200):                                   # warm-up
            w.term.debit(card, 1)
        ts = []
        for _ in range(n):
            t0 = time.perf_counter_ns()
            w.term.debit(card, 1)
            ts.append(time.perf_counter_ns() - t0)
        codec = Codec(cfg)
        tok_size = TopUpToken(b"\0" * 7, 0, 0, b"\0" * 8,
                              b"\0" * (0 if cfg.level == "L0" else cfg.tag_bits // 8)).size
        ts.sort()
        rows.append({"level": cfg.label, "n": n,
                     "mean_us": round(statistics.mean(ts) / 1e3, 2),
                     "p50_us": round(ts[n // 2] / 1e3, 2),
                     "p95_us": round(ts[int(n * 0.95)] / 1e3, 2),
                     "record_bytes": codec.record_len, "card_memory_bytes": codec.memory_len,
                     "mac_tag_bytes": codec.tag_len,
                     "auth_bytes": 16 if cfg.challenge else 0,
                     "topup_token_bytes": tok_size})
    write_csv(out / "e5_overhead.csv", rows)
    write_md(out / "e5_overhead.md", rows, "E5 overhead per debit")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=1000)
    ap.add_argument("--e2-attempts", type=int, default=100_000)
    ap.add_argument("--e5-n", type=int, default=5_000)
    ap.add_argument("--seed", default="13523047")
    ap.add_argument("--out", default="results")
    ap.add_argument("--only", default="1,2,3,4,5")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    only = set(a.only.split(","))
    t0 = time.time()
    if "1" in only: e1_main(a.trials, a.seed, out); print("E1 done")
    if "2" in only: e2_truncation(a.e2_attempts, a.seed, out); print("E2 done")
    if "3" in only: e3_sync(a.trials, a.seed, out); print("E3 done")
    if "4" in only: e4_tearing(a.trials, a.seed, out); print("E4 done")
    if "5" in only: e5_overhead(a.e5_n, a.seed, out); print("E5 done")
    print(f"total {time.time()-t0:.1f}s -> {out}/")


if __name__ == "__main__":
    main()
