"""Deterministic sanity tests: run with  python -m pytest -q"""
import random

from svcsim.attacks import (World, a1_forgery, a2_rollback, a3_topup_replay,
                            a4a_transplant, a4b_full_clone, honest)
from svcsim.model import Config
from svcsim.primitives import aes_cmac, kdf_counter


def run(cfg, fn, n=50):
    rng = random.Random(1)
    return sum(fn(World(cfg, rng)).online for _ in range(n))


def test_cmac_rfc4493_vector():
    # RFC 4493 Example 1 (empty message)
    k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    assert aes_cmac(k, b"").hex() == "bb1d6929e95937287fa37d129b756746"


def test_kdf_diversifies():
    m = b"\x01" * 32
    assert kdf_counter(m, b"L", b"uid1", 16) != kdf_counter(m, b"L", b"uid2", 16)


def test_no_false_rejects():
    for cfg in (Config("L0"), Config("L1"), Config("L2"), Config("L2", challenge=True)):
        assert run(cfg, honest) == 0


def test_expected_pattern():
    L0, L1 = Config("L0"), Config("L1")
    L2n, L2 = Config("L2", reference="none"), Config("L2")
    assert run(L0, a1_forgery) == 0 and run(L1, a1_forgery) == 50
    assert run(L1, a2_rollback) == 0           # old record still has a valid MAC
    assert run(L2n, a2_rollback) == 0          # counter alone, no reference
    assert run(L2, a2_rollback) == 50
    assert run(L1, a3_topup_replay) == 0 and run(L2n, a3_topup_replay) == 50
    assert run(L1, a4a_transplant) == 50
    assert run(Config("L2", challenge=True), a4b_full_clone) == 50


def test_clone_who_is_rejected():
    rng = random.Random(1)
    l2 = [a4b_full_clone(World(Config("L2"), rng)).who for _ in range(20)]
    cr = [a4b_full_clone(World(Config("L2", challenge=True), rng)).who for _ in range(20)]
    assert set(l2) == {"genuine"}              # counter blocks the second device
    assert set(cr) == {"clone"}                # challenge-response blocks the clone
