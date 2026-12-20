"""Card, terminal (with SAM) and issuer-backend model.

Protection levels
  L0  plaintext balance
  L1  balance || MAC_Kcard(level || UID || balance)
  L2  balance || ctr || MAC_Kcard(level || UID || balance || ctr)
      + counter check against a trusted reference (terminal or backend)
      + optional session-nonce challenge-response (challenge=True)
      + optional dual-slot anti-tearing record (anti_tearing=True)

The card is modelled as a passive memory card: MACs are computed by the SAM
inside the terminal, as in SAM-based stored-value schemes. Only when
challenge=True does the card hold a secret key (secure element).
"""
from __future__ import annotations

import hmac as _hmac
import random
import struct
from dataclasses import dataclass, replace
from typing import Optional

from .primitives import KEY_LEN, hmac_sha256, kdf_counter, mac

LEVELS = ("L0", "L1", "L2")
REFERENCES = ("none", "local", "synced")
# Rejection reasons that count as "attack detected"
SECURITY_REASONS = {"mac", "rollback", "auth", "replay", "token-mac", "token-uid"}


# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Config:
    level: str = "L2"
    mac_alg: str = "hmac"        # "hmac" (HMAC-SHA256) or "cmac" (AES-128-CMAC)
    tag_bits: int = 64           # truncated tag length
    reference: str = "synced"    # L2 counter reference: none | local | synced
    challenge: bool = False      # L2 option: challenge-response card auth
    anti_tearing: bool = False   # L2 option: dual-slot record

    def __post_init__(self):
        if self.level not in LEVELS or self.reference not in REFERENCES:
            raise ValueError("bad level/reference")
        if self.level != "L2" and (self.challenge or self.anti_tearing):
            raise ValueError("challenge/anti_tearing need L2")

    @property
    def label(self) -> str:
        s = self.level
        if self.level == "L2":
            s += {"none": "-noref", "local": "-local", "synced": ""}[self.reference]
            s += "+CR" if self.challenge else ""
            s += "+AT" if self.anti_tearing else ""
        if self.level != "L0":
            s += "/cmac" if self.mac_alg == "cmac" else ""
            s += f"/t{self.tag_bits}" if self.tag_bits != 64 else ""
        return s


# --------------------------------------------------------------------------- #
class Codec:
    """Serialises and verifies the balance record stored on the card."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.body_len = 8 if cfg.level == "L2" else 4
        self.tag_len = 0 if cfg.level == "L0" else cfg.tag_bits // 8
        self.record_len = self.body_len + self.tag_len
        self.slots = 2 if cfg.anti_tearing else 1
        self.memory_len = self.record_len * self.slots

    def _tag(self, key: bytes, uid: bytes, body: bytes) -> bytes:
        msg = self.cfg.level.encode() + uid + body
        return mac(self.cfg.mac_alg, key, msg, self.cfg.tag_bits)

    def encode(self, uid: bytes, key: bytes, balance: int, ctr: Optional[int]) -> bytes:
        if self.cfg.level == "L2":
            body = struct.pack(">II", balance, ctr or 0)
        else:
            body = struct.pack(">I", balance)
        return body if self.cfg.level == "L0" else body + self._tag(key, uid, body)

    def decode_record(self, uid: bytes, key: bytes, rec: bytes):
        body, tag = rec[: self.body_len], rec[self.body_len:]
        if self.tag_len and not _hmac.compare_digest(self._tag(key, uid, body), tag):
            return None
        if self.cfg.level == "L2":
            return struct.unpack(">II", body)
        return struct.unpack(">I", body)[0], None

    def decode(self, uid: bytes, key: bytes, mem: bytes):
        """Return (balance, ctr, slot) of the newest valid slot, or None."""
        best, rl = None, self.record_len
        for s in range(self.slots):
            r = self.decode_record(uid, key, mem[s * rl:(s + 1) * rl])
            if r and (best is None or (r[1] or 0) > (best[1] or 0)):
                best = (r[0], r[1], s)
        return best


# --------------------------------------------------------------------------- #
class SAM:
    """Secure Access Module: holds the master key, derives per-card keys."""

    def __init__(self, master: bytes, cfg: Config):
        self.master, self.cfg = master, cfg

    def card_key(self, uid: bytes) -> bytes:
        return kdf_counter(self.master, b"CARD-MAC", uid, KEY_LEN[self.cfg.mac_alg])

    def auth_key(self, uid: bytes) -> bytes:
        return kdf_counter(self.master, b"CARD-AUTH", uid, 32)

    def topup_key(self, uid: bytes) -> bytes:
        return kdf_counter(self.master, b"TOPUP", uid, KEY_LEN[self.cfg.mac_alg])


class Card:
    """Passive memory card (optionally with a secure-element auth key)."""

    def __init__(self, uid: bytes, mem_len: int, key: Optional[bytes] = None):
        self.uid, self.mem, self.key = uid, bytearray(mem_len), key

    def read(self) -> bytes:
        return bytes(self.mem)

    def write(self, offset: int, data: bytes, tear_at: Optional[int] = None):
        """Non-atomic write; tear_at simulates card removal after n bytes."""
        n = len(data) if tear_at is None else tear_at
        self.mem[offset:offset + n] = data[:n]

    # attacker interface (physical access with a reader)
    def dump(self) -> bytes:
        return bytes(self.mem)

    def restore(self, image: bytes):
        self.mem = bytearray(image)

    def respond(self, nonce: bytes) -> Optional[bytes]:
        if self.key is None:
            return None
        return hmac_sha256(self.key, b"CR" + self.uid + nonce)[:8]


@dataclass(frozen=True)
class TopUpToken:
    uid: bytes
    amount: int
    bind_ctr: int          # card counter the token is bound to (used at L2)
    token_id: bytes
    tag: bytes = b""

    def body(self) -> bytes:
        return self.uid + struct.pack(">II", self.amount, self.bind_ctr) + self.token_id

    @property
    def size(self) -> int:
        return len(self.body()) + len(self.tag)


@dataclass
class LogEntry:
    seq: int
    tid: int
    kind: str              # "debit" | "topup"
    uid: bytes
    bal_before: int
    ctr_before: Optional[int]
    amount: int
    token_id: Optional[bytes] = None


@dataclass
class Result:
    ok: bool
    reason: str = "ok"

    @property
    def security_reject(self) -> bool:
        return (not self.ok) and self.reason in SECURITY_REASONS


# --------------------------------------------------------------------------- #
class Backend:
    """Issuer backend: card issuance, top-up tokens, counter reference,
    and post-hoc reconciliation of uploaded transaction logs."""

    def __init__(self, cfg: Config, master: bytes, rng: random.Random):
        self.cfg, self.rng = cfg, rng
        self.sam, self.codec = SAM(master, cfg), Codec(cfg)
        self.opening: dict[bytes, int] = {}
        self.global_ctr: dict[bytes, int] = {}
        self.logs: list[LogEntry] = []
        self._seq = 0

    def tick(self) -> int:
        self._seq += 1
        return self._seq

    def issue_card(self, balance: int, uid: Optional[bytes] = None) -> Card:
        uid = uid or self.rng.randbytes(7)
        key = self.sam.auth_key(uid) if self.cfg.challenge else None
        card = Card(uid, self.codec.memory_len, key)
        card.write(0, self.codec.encode(uid, self.sam.card_key(uid), balance, 0))
        self.opening[uid] = balance
        self.global_ctr[uid] = 0
        return card

    def issue_topup(self, uid: bytes, amount: int, bind_ctr: int) -> TopUpToken:
        tok = TopUpToken(uid, amount, bind_ctr, self.rng.randbytes(8))
        if self.cfg.level != "L0":
            tag = mac(self.cfg.mac_alg, self.sam.topup_key(uid), b"TU" + tok.body(),
                      self.cfg.tag_bits)
            tok = replace(tok, tag=tag)
        return tok

    def ingest(self, entries: list[LogEntry]):
        self.logs.extend(entries)

    def reconcile(self) -> dict[bytes, set[str]]:
        """Replay all logs in order; flag balance mismatches, counter reuse,
        duplicate top-up tokens and unknown UIDs."""
        flags: dict[bytes, set[str]] = {}
        bal, seen_ctr, used = dict(self.opening), {}, set()
        for e in sorted(self.logs, key=lambda x: x.seq):
            f = flags.setdefault(e.uid, set())
            if e.uid not in bal:
                f.add("unknown-uid")
                continue
            if e.bal_before != bal[e.uid]:
                f.add("balance-mismatch")
            if e.ctr_before is not None:
                s = seen_ctr.setdefault(e.uid, set())
                if e.ctr_before in s:
                    f.add("counter-reuse")
                s.add(e.ctr_before)
            if e.kind == "topup":
                if e.token_id in used:
                    f.add("token-replay")
                used.add(e.token_id)
            delta = e.amount if e.kind == "topup" else -e.amount
            bal[e.uid] = e.bal_before + delta
        return {u: r for u, r in flags.items() if r}


# --------------------------------------------------------------------------- #
class Terminal:
    """Offline terminal with a SAM. Uploads logs and exchanges counters on sync."""

    def __init__(self, tid: int, cfg: Config, backend: Backend, rng: random.Random):
        self.tid, self.cfg, self.backend, self.rng = tid, cfg, backend, rng
        self.sam = SAM(backend.sam.master, cfg)   # SAM provisioned by issuer
        self.codec = Codec(cfg)
        self.local_ctr: dict[bytes, int] = {}
        self.pending: list[LogEntry] = []

    # -- counter reference -------------------------------------------------- #
    def _ref(self, uid: bytes) -> Optional[int]:
        if self.cfg.reference == "synced":          # online / ideal sync
            return self.backend.global_ctr.get(uid)
        if self.cfg.reference == "local":
            return self.local_ctr.get(uid)
        return None

    def _set_ref(self, uid: bytes, ctr: int):
        self.local_ctr[uid] = max(ctr, self.local_ctr.get(uid, -1))
        if self.cfg.reference == "synced":
            g = self.backend.global_ctr
            g[uid] = max(ctr, g.get(uid, -1))

    def push(self):
        """Upload logs and local counters to the backend."""
        self.backend.ingest(self.pending)
        self.pending = []
        g = self.backend.global_ctr
        for u, c in self.local_ctr.items():
            g[u] = max(c, g.get(u, -1))

    def pull(self):
        """Download the backend's counter table."""
        for u, c in self.backend.global_ctr.items():
            self.local_ctr[u] = max(c, self.local_ctr.get(u, -1))

    # -- protocol ----------------------------------------------------------- #
    def _authenticate(self, card: Card) -> bool:
        nonce = self.rng.randbytes(8)
        resp = card.respond(nonce)
        exp = hmac_sha256(self.sam.auth_key(card.uid), b"CR" + card.uid + nonce)[:8]
        return resp is not None and _hmac.compare_digest(resp, exp)

    def _open(self, card: Card):
        if self.cfg.challenge and not self._authenticate(card):
            return None, Result(False, "auth")
        key = self.sam.card_key(card.uid)
        st = self.codec.decode(card.uid, key, card.read())
        if st is None:
            return None, Result(False, "mac")
        bal, ctr, slot = st
        if self.cfg.level == "L2" and self.cfg.reference != "none":
            ref = self._ref(card.uid)
            if ref is not None and ctr < ref:
                return None, Result(False, "rollback")
        return (key, bal, ctr, slot), None

    def _commit(self, card, key, new_bal, ctr, slot, tear_at) -> bool:
        new_ctr = None if ctr is None else ctr + 1
        rec = self.codec.encode(card.uid, key, new_bal, new_ctr)
        off = (1 - slot) * self.codec.record_len if self.codec.slots == 2 else 0
        card.write(off, rec, tear_at)
        if card.read()[off:off + len(rec)] != rec:      # read-back verification
            return False
        if new_ctr is not None:
            self._set_ref(card.uid, new_ctr)
        return True

    def _log(self, kind, uid, bal, ctr, amount, token_id=None):
        self.pending.append(LogEntry(self.backend.tick(), self.tid, kind, uid,
                                     bal, ctr, amount, token_id))

    def debit(self, card: Card, amount: int, tear_at: Optional[int] = None) -> Result:
        st, err = self._open(card)
        if err:
            return err
        key, bal, ctr, slot = st
        if bal < amount:
            return Result(False, "insufficient")
        if not self._commit(card, key, bal - amount, ctr, slot, tear_at):
            return Result(False, "tear")
        self._log("debit", card.uid, bal, ctr, amount)
        return Result(True)

    def topup(self, card: Card, tok: TopUpToken, tear_at: Optional[int] = None) -> Result:
        st, err = self._open(card)
        if err:
            return err
        key, bal, ctr, slot = st
        if tok.uid != card.uid:
            return Result(False, "token-uid")
        if self.cfg.level != "L0":
            exp = mac(self.cfg.mac_alg, self.sam.topup_key(tok.uid), b"TU" + tok.body(),
                      self.cfg.tag_bits)
            if not _hmac.compare_digest(exp, tok.tag):
                return Result(False, "token-mac")
        if self.cfg.level == "L2" and tok.bind_ctr != ctr:
            return Result(False, "replay")
        if not self._commit(card, key, bal + tok.amount, ctr, slot, tear_at):
            return Result(False, "tear")
        self._log("topup", card.uid, bal, ctr, tok.amount, tok.token_id)
        return Result(True)
