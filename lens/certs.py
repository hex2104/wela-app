"""The certificate LENS makes for itself when it serves a team, so that the browser's connection is encrypted (https): the
sign-in needs that, because a browser seals a password only on a secure page.

A self-signed X.509 certificate (RSA 2048, SHA-256), written with the standard library alone. It can only say who this PC is:
it is not a certificate authority, so trusting it lets nobody vouch for another site. A browser warns about it until the PC
that opens LENS trusts it (host/for-the-team/trust-certificate.cmd) - or until the company gives this PC a certificate of its own.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import math
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Tuple

from . import seal

DAYS = 825           # the longest a browser on a phone or a Mac accepts
_RSA, _SHA256RSA = "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11"


# ------------------------------------------------------------------ DER: a tag, a length, the content
def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + size + body


def _seq(*parts: bytes) -> bytes:
    return _tlv(0x30, *parts)


def _int(i: int) -> bytes:
    return _tlv(0x02, i.to_bytes(i.bit_length() // 8 + 1, "big"))


def _oid(dotted: str) -> bytes:
    a, b, *rest = (int(x) for x in dotted.split("."))
    out = bytearray([a * 40 + b])
    for n in rest:
        part = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            part.append(0x80 | (n & 0x7F))
        out += bytes(reversed(part))
    return _tlv(0x06, bytes(out))


def _algo(dotted: str) -> bytes:
    return _seq(_oid(dotted), _tlv(0x05))


def _when(t: datetime) -> bytes:
    return _tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode()) if t.year < 2050 else _tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def _ext(dotted: str, value: bytes, critical: bool = False) -> bytes:
    return _seq(_oid(dotted), _tlv(0x01, b"\xff") if critical else b"", _tlv(0x04, value))


def _pem(kind: str, der: bytes) -> str:
    text = base64.b64encode(der).decode()
    line = "-" * 5
    return "\n".join([f"{line}BEGIN {kind}{line}", *(text[i:i + 64] for i in range(0, len(text), 64)), f"{line}END {kind}{line}", ""])


# ------------------------------------------------------------------ the certificate
def _key() -> Tuple[int, int, int, int, int]:
    e = 65537
    while True:
        p, q = seal._prime(1024), seal._prime(1024)
        if p != q and math.gcd(e, (p - 1) * (q - 1)) == 1 and (p * q).bit_length() == 2048:
            return p * q, e, pow(e, -1, (p - 1) * (q - 1)), p, q


def _sign(data: bytes, n: int, d: int) -> bytes:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, 8.2.1)."""
    info = _seq(_algo("2.16.840.1.101.3.4.2.1"), _tlv(0x04, hashlib.sha256(data).digest()))
    k = (n.bit_length() + 7) // 8
    em = b"\0\1" + b"\xff" * (k - len(info) - 3) + b"\0" + info
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def make(title: str, names: Iterable[str], ips: Iterable[str], days: int = DAYS, now: datetime = None) -> Tuple[bytes, str, str]:
    """-> (the certificate in DER, the same in PEM, its private key in PEM), for these host names and IP addresses."""
    n, e, d, p, q = _key()
    now = now or datetime.now(timezone.utc)
    who = _seq(_tlv(0x31, _seq(_oid("2.5.4.3"), _tlv(0x0C, title[:64].encode("utf-8")))))
    public = _seq(_int(n), _int(e))
    ident = hashlib.sha1(public).digest()
    alt = [_tlv(0x82, x.encode("ascii")) for x in names] + [_tlv(0x87, ipaddress.ip_address(x).packed) for x in ips]
    body = _seq(
        _tlv(0xA0, _int(2)),                                                    # version 3
        _int(secrets.randbits(120) | 1 << 120),
        _algo(_SHA256RSA), who,
        _seq(_when(now - timedelta(days=1)), _when(now + timedelta(days=days))),
        who,
        _seq(_algo(_RSA), _tlv(0x03, b"\0", public)),
        _tlv(0xA3, _seq(
            _ext("2.5.29.19", _seq(), True),                                    # not a certificate authority
            _ext("2.5.29.15", b"\x03\x02\x05\xa0", True),                       # signs a handshake, takes a key: nothing else
            _ext("2.5.29.37", _seq(_oid("1.3.6.1.5.5.7.3.1"))),                 # for a server
            _ext("2.5.29.17", _seq(*alt)),
            _ext("2.5.29.14", _tlv(0x04, ident)),
            _ext("2.5.29.35", _seq(_tlv(0x80, ident))))))
    der = _seq(body, _algo(_SHA256RSA), _tlv(0x03, b"\0", _sign(body, n, d)))
    private = _seq(_int(0), _int(n), _int(e), _int(d), _int(p), _int(q), _int(d % (p - 1)), _int(d % (q - 1)), _int(pow(q, -1, p)))
    return der, _pem("CERTIFICATE", der), _pem("RSA PRIVATE " + "KEY", private)


def plain_names(names: Iterable[str]) -> List[str]:
    """The names a certificate can carry, once each, in lower case (one with other letters goes in as the web writes it)."""
    out = []
    for x in names:
        try:
            x = str(x or "").strip().strip(".").lower().encode("idna").decode("ascii")
        except UnicodeError:
            continue
        if x and x not in out:
            out.append(x)
    return out


def prints(der: bytes) -> dict:
    """The certificate's fingerprints: Windows shows the first when it asks whether to trust it."""
    return {"sha1": hashlib.sha1(der).hexdigest().upper(), "sha256": hashlib.sha256(der).hexdigest().upper()}


def in_groups(sha1: str) -> str:
    """As people compare it: eight characters at a time."""
    return " ".join(sha1[i:i + 8] for i in range(0, len(sha1), 8))


def write_private(path: str, text: str) -> None:
    """The private key: readable by this PC's user only (on Windows it takes the folder's rights)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(text)
