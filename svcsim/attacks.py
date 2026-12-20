"""Attacker model and per-trial attack scenarios A1-A5.

The attacker has physical access to cards with a generic reader/writer: they can
read, dump, edit and restore card memory and set a clone's UID, but they do NOT
know the master key or any per-card key (no SAM compromise, no side channels).
"""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass

from .model import Backend, Card, Config, Terminal


@dataclass
class Outcome:
    online: bool    # malicious operation rejected by terminal (security reason)
    backend: bool   # flagged later by backend reconciliation
    gained: int     # value obtained beyond the legitimate balance (0 if blocked)
    who: str = ""   # A4b only: which device was rejected ("clone", "genuine", "")


class World:
    def __init__(self, cfg: Config, rng: random.Random, n_terminals: int = 1):
        self.cfg, self.rng = cfg, rng
        self.backend = Backend(cfg, rng.randbytes(32), rng)
        self.terms = [Terminal(i, cfg, self.backend, rng) for i in range(n_terminals)]
        self.term = self.terms[0]

    def issue(self, lo=20_000, hi=100_000) -> Card:
        return self.backend.issue_card(self.rng.randint(lo, hi))

    def state(self, card: Card):
        """Oracle (simulation only): true decoded state of a card."""
        key = self.backend.sam.card_key(card.uid)
        return self.backend.codec.decode(card.uid, key, card.read())

    def warmup(self, card: Card, n_max=5, term=None):
        for _ in range(self.rng.randint(1, n_max)):
            (term or self.rng.choice(self.terms)).debit(card, self.rng.randint(100, 2_000))

    def sync_all(self):
        for t in self.terms:
            t.push()
        for t in self.terms:
            t.pull()

    def flagged(self, *cards: Card) -> bool:
        self.sync_all()
        flags = self.backend.reconcile()
        return any(c.uid in flags for c in cards)


def _edit_balance(cfg: Config, codec, image: bytes, new_balance: int) -> bytearray:
    img = bytearray(image)
    for s in range(codec.slots):
        off = s * codec.record_len
        img[off:off + 4] = struct.pack(">I", new_balance)
    return img


# --------------------------------------------------------------------------- #
def honest(w: World) -> Outcome:
    """Control: legitimate usage only. Any security reject is a false reject."""
    card = w.issue()
    rejects = 0
    for _ in range(w.rng.randint(3, 10)):
        bal = w.state(card)[0]
        if w.rng.random() < 0.2:
            st = w.state(card)
            tok = w.backend.issue_topup(card.uid, w.rng.randint(10_000, 50_000), st[1] or 0)
            r = w.term.topup(card, tok)
        else:
            r = w.term.debit(card, w.rng.randint(100, min(2_000, max(100, bal))))
        rejects += r.security_reject
    return Outcome(online=rejects > 0, backend=w.flagged(card), gained=0)


def a1_forgery(w: World) -> Outcome:
    """A1: edit the stored balance to a large value."""
    card = w.issue()
    w.warmup(card, term=w.term)
    real = w.state(card)[0]
    card.restore(_edit_balance(w.cfg, w.term.codec, card.dump(), 1_000_000))
    amount = real + w.rng.randint(1_000, 50_000)          # more than real balance
    r = w.term.debit(card, amount)
    return Outcome(r.security_reject, w.flagged(card), amount - real if r.ok else 0)


def a2_rollback(w: World) -> Outcome:
    """A2: dump a valid state, spend, then restore the old dump."""
    card = w.issue()
    w.warmup(card, term=w.term)
    dump, old_bal = card.dump(), w.state(card)[0]
    spent = 0
    for _ in range(w.rng.randint(1, 5)):
        a = w.rng.randint(100, 2_000)
        spent += a if w.term.debit(card, a).ok else 0
    card.restore(dump)
    amount = w.rng.randint(100, min(2_000, old_bal))
    r = w.term.debit(card, amount)
    return Outcome(r.security_reject, w.flagged(card), min(amount, spent) if r.ok else 0)


def a3_topup_replay(w: World) -> Outcome:
    """A3: capture a legitimate top-up token and replay it later."""
    card = w.issue()
    w.warmup(card, term=w.term)
    tok = w.backend.issue_topup(card.uid, w.rng.randint(10_000, 50_000), w.state(card)[1] or 0)
    w.term.topup(card, tok)
    w.warmup(card, n_max=3, term=w.term)
    r = w.term.topup(card, tok)                          # replay
    return Outcome(r.security_reject, w.flagged(card), tok.amount if r.ok else 0)


def a4a_transplant(w: World) -> Outcome:
    """A4a: copy a victim's record onto the attacker's own card (different UID)."""
    victim = w.issue(200_000, 500_000)
    attacker = w.issue(1_000, 5_000)
    attacker.restore(victim.dump())
    amount = w.rng.randint(50_000, 150_000)
    r = w.term.debit(attacker, amount)
    return Outcome(r.security_reject, w.flagged(attacker, victim), amount if r.ok else 0)


def a4b_full_clone(w: World) -> Outcome:
    """A4b: emulate the victim's UID and copy its memory (key not extracted).
    Clone spends first, then the genuine card is used."""
    victim = w.issue()
    w.warmup(victim, term=w.term)
    clone = Card(victim.uid, len(victim.mem), key=None)
    clone.restore(victim.dump())
    a1, a2 = w.rng.randint(100, 2_000), w.rng.randint(100, 2_000)
    r_clone = w.term.debit(clone, a1)
    r_victim = w.term.debit(victim, a2)
    online = r_clone.security_reject or r_victim.security_reject
    gained = a1 if (r_clone.ok and r_victim.ok) else 0
    who = "clone" if r_clone.security_reject else "genuine" if r_victim.security_reject else ""
    return Outcome(online, w.flagged(victim), gained, who)


def a5_truncation(w: World) -> Outcome:
    """A5: forge balance and guess a random truncated tag (one online attempt)."""
    card = w.issue()
    real = w.state(card)[0]
    codec = w.term.codec
    img = _edit_balance(w.cfg, codec, card.dump(), 1_000_000)
    for s in range(codec.slots):
        off = s * codec.record_len + codec.body_len
        img[off:off + codec.tag_len] = w.rng.randbytes(codec.tag_len)
    card.restore(img)
    amount = real + 1_000
    r = w.term.debit(card, amount)
    return Outcome(r.security_reject, w.flagged(card), 1_000 if r.ok else 0)


ATTACKS = {
    "A1 forgery": a1_forgery,
    "A2 rollback": a2_rollback,
    "A3 top-up replay": a3_topup_replay,
    "A4a record transplant": a4a_transplant,
    "A4b full clone": a4b_full_clone,
    "A5 tag guess (t=32)": a5_truncation,
}
