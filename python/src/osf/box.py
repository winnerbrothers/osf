# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Data and file encryption (AES-256-GCM), password-wrapped keys. Spec sections 6 and 7."""
from __future__ import annotations

import hashlib
import os
import tempfile
from typing import BinaryIO, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import LABEL, Data, KeyLike, MAX_T, Rejected, _hmac, as_key, b64u, now_ms, parse_t, to_bytes, unb64u

MAGIC = b"OSFFILE\n"
CHUNK = 65536
PBKDF2_ROUNDS = 600_000


def encrypt(key: KeyLike, data: Data, aad: Data = "", *, now: Optional[int] = None) -> str:
    """Encrypt text or bytes. The result is plain ASCII, safe for a DB column, JSON or a URL."""
    t, salt, iv = now_ms() if now is None else now, os.urandom(16), os.urandom(12)
    return _encrypt(key, to_bytes(data), to_bytes(aad), t, salt, iv)


def _encrypt(key, data, aad, t, salt, iv):
    head = f"osfe.{t}.{b64u(salt)}"
    ek = _hmac(as_key(key).state_key(t), f"{LABEL}|enc|{salt.hex()}".encode())
    return head + "." + b64u(iv + AESGCM(ek).encrypt(iv, data, head.encode() + b"|" + aad))


def decrypt(key: KeyLike, box: str, aad: Data = "") -> bytes:
    """Return the original bytes, or raise `Rejected` if anything was changed or the key is wrong."""
    try:
        tag_, ts, s, body = box.split(".")
    except (ValueError, AttributeError):
        raise Rejected("malformed") from None
    t, salt, raw = parse_t(ts), unb64u(s), unb64u(body)
    if tag_ != "osfe" or len(salt) != 16 or len(raw) < 28:
        raise Rejected("malformed")
    ek = _hmac(as_key(key).state_key(t), f"{LABEL}|enc|{salt.hex()}".encode())
    try:
        return AESGCM(ek).decrypt(raw[:12], raw[12:], f"osfe.{ts}.{s}|".encode() + to_bytes(aad))
    except InvalidTag:
        raise Rejected("wrong key or altered data") from None


def decrypt_text(key: KeyLike, box: str, aad: Data = "") -> str:
    return decrypt(key, box, aad).decode("utf-8")


def _iv(i: int, last: bool) -> bytes:
    return b"\0\0\0" + i.to_bytes(8, "big") + (b"\1" if last else b"\0")


def encrypt_stream(key: KeyLike, src: BinaryIO, dst: BinaryIO) -> None:
    t, salt = now_ms(), os.urandom(16)
    head = MAGIC + t.to_bytes(8, "big") + salt
    gcm = AESGCM(_hmac(as_key(key).state_key(t), f"{LABEL}|file|{salt.hex()}".encode()))
    dst.write(head)
    i, cur = 0, _read(src, CHUNK)
    while True:
        nxt = _read(src, CHUNK) if len(cur) == CHUNK else b""
        dst.write(gcm.encrypt(_iv(i, not nxt), cur, head))
        if not nxt:
            return
        i, cur = i + 1, nxt


def decrypt_stream(key: KeyLike, src: BinaryIO, dst: BinaryIO) -> None:
    """Chunks are authenticated before they are written, but only a normal return proves the file is complete."""
    head = _read(src, 32)
    if len(head) != 32 or head[:8] != MAGIC or int.from_bytes(head[8:16], "big") > MAX_T:
        raise Rejected("not an OSF file")
    t, salt = int.from_bytes(head[8:16], "big"), head[16:]
    gcm = AESGCM(_hmac(as_key(key).state_key(t), f"{LABEL}|file|{salt.hex()}".encode()))
    i, cur = 0, _read(src, CHUNK + 16)
    while True:
        nxt = _read(src, CHUNK + 16) if len(cur) == CHUNK + 16 else b""
        try:
            dst.write(gcm.decrypt(_iv(i, not nxt), cur, head))
        except (InvalidTag, ValueError):
            raise Rejected("wrong key, altered or truncated file") from None
        if not nxt:
            return
        i, cur = i + 1, nxt


def _read(f: BinaryIO, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        b = f.read(n - len(out))
        if not b:
            break
        out += b
    return bytes(out)


def _file(fn, key, src, dst):
    """Write to a temporary file and rename, so a failure never leaves partial output."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dst)), prefix=".osf-")
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            fn(key, inp, out)
            out.flush()
            os.fsync(out.fileno())                         # the caller may delete the source next
        os.replace(tmp, dst)
    except BaseException:
        os.unlink(tmp)
        raise


def encrypt_file(key: KeyLike, src: str, dst: str) -> None:
    _file(encrypt_stream, key, src, dst)


def decrypt_file(key: KeyLike, src: str, dst: str) -> None:
    _file(decrypt_stream, key, src, dst)


def lock_key(key: KeyLike, password: str) -> str:
    """Wrap a key with a password for backup. Strength is that of the password."""
    salt, iv = os.urandom(16), os.urandom(12)
    head = f"osfl.{PBKDF2_ROUNDS}.{b64u(salt)}"
    wk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS, 32)
    return head + "." + b64u(iv + AESGCM(wk).encrypt(iv, as_key(key).text().encode(), head.encode()))


def unlock_key(locked: str, password: str) -> str:
    try:
        p, rounds, s, body = locked.split(".")
    except (ValueError, AttributeError):
        raise Rejected("malformed") from None
    salt, raw = unb64u(s), unb64u(body)
    if p != "osfl" or rounds != str(PBKDF2_ROUNDS) or len(salt) != 16 or len(raw) < 28:
        raise Rejected("malformed")
    wk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS, 32)
    try:
        return AESGCM(wk).decrypt(raw[:12], raw[12:], f"osfl.{rounds}.{s}".encode()).decode()
    except InvalidTag:
        raise Rejected("wrong password or altered data") from None
