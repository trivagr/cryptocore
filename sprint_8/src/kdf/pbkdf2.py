"""Реализация PBKDF2-HMAC-SHA256 (RFC 2898) на основе HMAC/SHA256 проекта."""

from __future__ import annotations

import struct

from ..hash.sha256 import SHA256
from ..mac.hmac import HMAC

_HEX_DIGITS = "0123456789abcdefABCDEF"
_HMAC32_SUFFIX = (
    b"\x80" + b"\x00" * 23 + ((64 + 32) * 8).to_bytes(8, "big")
)


def _coerce_password(password: bytes | str) -> bytes:
    """Привести пароль (str или bytes-like) к bytes."""
    if isinstance(password, str):
        return password.encode("utf-8")
    if isinstance(password, (bytes, bytearray, memoryview)):
        return bytes(password)
    raise TypeError("password must be bytes-like or str")


def _coerce_salt(salt: bytes | str) -> bytes:
    """Привести salt (bytes-like или str/hex) к bytes."""
    if isinstance(salt, str):
        if (
            len(salt) % 2 == 0
            and all(ch in _HEX_DIGITS for ch in salt)
        ):
            return bytes.fromhex(salt)
        return salt.encode("utf-8")
    if isinstance(salt, (bytes, bytearray, memoryview)):
        return bytes(salt)
    raise TypeError("salt must be bytes-like or str")


def _validate_iterations(iterations: int) -> int:
    """Проверить, что число итераций — целое >= 1."""
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise TypeError("iterations must be an integer")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    return iterations


def _validate_dklen(dklen: int) -> int:
    """Проверить, что длина ключа — целое >= 1."""
    if isinstance(dklen, bool) or not isinstance(dklen, int):
        raise TypeError("dklen must be an integer")
    if dklen < 1:
        raise ValueError("dklen must be at least 1")
    return dklen


def _prepare_hmac_sha256_32(password: bytes):
    """Подготовить быструю функцию HMAC-SHA256 для 32-байтных сообщений."""
    context = HMAC(password)
    inner = SHA256()
    inner.update(context._ipad)
    outer = SHA256()
    outer.update(context._opad)
    ipad_state = inner.h
    opad_state = outer.h
    worker = SHA256()
    suffix = _HMAC32_SUFFIX
    pack = struct.pack

    def prf(message: bytes) -> bytes:
        """Вычислить HMAC-SHA256(password, message) для 32-байтного message."""
        worker.h = ipad_state.copy()
        worker._compress(message + suffix)
        inner_digest = pack(">8I", *worker.h)
        worker.h = opad_state.copy()
        worker._compress(inner_digest + suffix)
        return pack(">8I", *worker.h)

    return prf


def pbkdf2_hmac_sha256(
    password: bytes | str,
    salt: bytes | str,
    iterations: int,
    dklen: int,
) -> bytes:
    """Вывести ключ длины dklen из пароля и salt по PBKDF2-HMAC-SHA256."""
    password_bytes = _coerce_password(password)
    salt_bytes = _coerce_salt(salt)
    iterations = _validate_iterations(iterations)
    dklen = _validate_dklen(dklen)

    blocks_needed = (dklen + 31) // 32
    if blocks_needed > 0xFFFFFFFF:
        raise ValueError("derived key is too long")

    prf32 = _prepare_hmac_sha256_32(password_bytes)
    derived = bytearray()

    for block_index in range(1, blocks_needed + 1):
        first = HMAC(password_bytes)
        first.update(salt_bytes)
        first.update(block_index.to_bytes(4, "big"))
        u = first.digest()
        accumulator = int.from_bytes(u, "big")

        for _ in range(iterations - 1):
            u = prf32(u)
            accumulator ^= int.from_bytes(u, "big")

        derived.extend(accumulator.to_bytes(32, "big"))

    return bytes(derived[:dklen])
