"""The sign-in page's username and password, sealed in the browser so that only LENS's server can read them.

The page asks this server for its public key and a one-time code (GET /api/auth/key), then encrypts
{"u": username, "p": password, "n": code} with RSA-OAEP and SHA-256 (WebCrypto) before sending it. The request then
carries only that ciphertext, so the browser's developer tools (Network, payload), a saved HAR file or anything else
that records the page's requests shows neither. The private key is made when LENS starts (2048-bit,
in memory only, never written; a new one each run); each code opens one sign-in, within NONCE_S, so a recorded
request cannot be sent again.

What it does not hide: the password field itself, while it is filled in, which any page's script or the developer tools'
console can read on any site. RSA-OAEP (RFC 8017) is done here with the standard library alone (pow on big ints);
the browser does the encrypting, with its own WebCrypto."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import threading
import time
from typing import Dict, List, Tuple

BITS = 2048
HLEN = 32                         # SHA-256
MAX = BITS // 8 - 2 * HLEN - 2    # the most bytes one RSA-OAEP block holds (190); longer input goes in several
NONCE_S = 600                     # a one-time code lasts 10 minutes
MAX_BLOCKS = 8

_lock = threading.Lock()
_key = None                       # (n, e, d), made once per run
_nonces: Dict[str, float] = {}
_SMALL = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]


def _now() -> float:   # the one-time codes' clock (the tests move it)
    return time.time()


class Stale(Exception):
    """Not a sealed sign-in this server can open: an old page (LENS restarted), a code used before or run out, or not
    sealed at all."""


def _prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1   # top two bits set: p*q has all BITS bits
        if any(c % p == 0 for p in _SMALL):
            continue
        d, r = c - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(24):   # Miller-Rabin
            x = pow(secrets.randbelow(c - 3) + 2, d, c)
            if x in (1, c - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, c)
                if x == c - 1:
                    break
            else:
                break
        else:
            return c


def _make() -> Tuple[int, int, int]:
    e = 65537
    while True:
        p, q = _prime(BITS // 2), _prime(BITS // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1 and (p * q).bit_length() == BITS:
            return p * q, e, pow(e, -1, phi)


def key() -> Tuple[int, int, int]:
    global _key
    with _lock:
        if _key is None:
            _key = _make()
        return _key


def warm() -> None:
    """Make the key in the background when LENS starts, so the first sign-in does not wait for it."""
    threading.Thread(target=key, daemon=True).start()


def _b64u(i: int) -> str:
    return base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def offer() -> dict:
    """For the sign-in page: the public key (a JWK for WebCrypto), a one-time code and the bytes one block holds."""
    n, e, _ = key()
    code, now = secrets.token_urlsafe(16), _now()
    with _lock:
        for k in [k for k, t in _nonces.items() if now - t > NONCE_S]:
            del _nonces[k]
        while len(_nonces) >= 500:
            del _nonces[next(iter(_nonces))]
        _nonces[code] = now
    return {"key": {"kty": "RSA", "n": _b64u(n), "e": _b64u(e), "alg": "RSA-OAEP-256", "ext": True},
            "nonce": code, "max": MAX}


def _mgf1(seed: bytes, length: int) -> bytes:
    out, c = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _open(block: bytes) -> bytes:
    """RSA-OAEP decryption with SHA-256 and MGF1-SHA-256, no label (RFC 8017, 7.1.2)."""
    n, _, d = key()
    k = (n.bit_length() + 7) // 8
    c = int.from_bytes(block, "big")
    if len(block) != k or c >= n:
        raise ValueError("not a block")
    em = pow(c, d, n).to_bytes(k, "big")
    seed = _xor(em[1:1 + HLEN], _mgf1(em[1 + HLEN:], HLEN))
    db = _xor(em[1 + HLEN:], _mgf1(seed, k - HLEN - 1))
    rest = db[HLEN:].lstrip(b"\0")
    if em[0] != 0 or not secrets.compare_digest(db[:HLEN], hashlib.sha256(b"").digest()) or rest[:1] != b"\1":
        raise ValueError("not a block")
    return rest[1:]


def _close(m: bytes, n: int, e: int) -> bytes:
    """RSA-OAEP encryption, as the browser's WebCrypto does it (here for the tests and the command line)."""
    k = (n.bit_length() + 7) // 8
    db = hashlib.sha256(b"").digest() + b"\0" * (k - len(m) - 2 * HLEN - 2) + b"\1" + m
    seed = secrets.token_bytes(HLEN)
    masked = _xor(db, _mgf1(seed, k - HLEN - 1))
    em = b"\0" + _xor(seed, _mgf1(masked, HLEN)) + masked
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")


def seal(offered: dict, username: str, password: str) -> List[str]:
    """What the sign-in page sends, made in Python: the tests use it."""
    jwk = offered["key"]
    n, e = (int.from_bytes(base64.urlsafe_b64decode(jwk[x] + "=" * (-len(jwk[x]) % 4)), "big") for x in ("n", "e"))
    data = json.dumps({"u": username, "p": password, "n": offered["nonce"]}).encode("utf-8")
    step = offered["max"]
    return [base64.b64encode(_close(data[i:i + step], n, e)).decode() for i in range(0, len(data), step)]


def unseal(blocks) -> Tuple[str, str]:
    """The username and password in a sealed sign-in; its one-time code is used up. Raises Stale."""
    try:
        if not isinstance(blocks, list) or not 1 <= len(blocks) <= MAX_BLOCKS:
            raise ValueError("not sealed")
        data = b"".join(_open(base64.b64decode(str(b), validate=True)) for b in blocks)
        j = json.loads(data.decode("utf-8"))
        with _lock:
            issued = _nonces.pop(str(j["n"]), None)
        if issued is None or _now() - issued > NONCE_S:
            raise ValueError("code used or run out")
        return str(j["u"]), str(j["p"])
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Stale("This sign-in page is out of date: reload it and sign in again.") from None
