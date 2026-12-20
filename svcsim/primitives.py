"""Cryptographic primitives: HMAC-SHA256 (RFC 2104), AES-CMAC (NIST SP 800-38B),
truncated MAC tags, and a NIST SP 800-108 counter-mode KDF."""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

KEY_LEN = {"hmac": 32, "cmac": 16}  # bytes of the per-card MAC key


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


_PRF = {"hmac": hmac_sha256, "cmac": aes_cmac}


def mac(alg: str, key: bytes, msg: bytes, tag_bits: int) -> bytes:
    """Compute a MAC and truncate it to the leftmost tag_bits bits."""
    if tag_bits % 8:
        raise ValueError("tag_bits must be a multiple of 8")
    full = _PRF[alg](key, msg)
    if tag_bits > 8 * len(full):
        raise ValueError("tag longer than MAC output")
    return full[: tag_bits // 8]


def mac_verify(alg: str, key: bytes, msg: bytes, tag: bytes) -> bool:
    """Constant-time verification of a (possibly truncated) tag."""
    return hmac.compare_digest(mac(alg, key, msg, 8 * len(tag)), tag)


def kdf_counter(master: bytes, label: bytes, context: bytes, out_len: int) -> bytes:
    """NIST SP 800-108 KDF in counter mode, PRF = HMAC-SHA256, r = 32 bits.

    K(i) = PRF(K_I, [i]_32 || Label || 0x00 || Context || [L]_32)
    Used for key diversification: K_card = KDF(master, label, card_UID).
    """
    L = struct.pack(">I", out_len * 8)
    out, i = b"", 1
    while len(out) < out_len:
        out += hmac_sha256(master, struct.pack(">I", i) + label + b"\x00" + context + L)
        i += 1
    return out[:out_len]
