"""Иерархия ключей: детерминированное получение ключей из master key через HMAC."""

from __future__ import annotations

from ..mac.hmac import HMAC


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    """Получить ключ длины length из master_key и уникального context."""
    if not isinstance(master_key, (bytes, bytearray, memoryview)):
        raise TypeError("master_key must be bytes-like")
    master_key = bytes(master_key)

    if isinstance(context, str):
        context_bytes = context.encode("utf-8")
    elif isinstance(context, (bytes, bytearray, memoryview)):
        context_bytes = bytes(context)
    else:
        raise TypeError("context must be str or bytes-like")

    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if length < 0:
        raise ValueError("length must not be negative")
    if length == 0:
        return b""
    if length > 32 * 0xFFFFFFFF:
        raise ValueError("requested length is too large")

    derived = bytearray()
    counter = 1
    while len(derived) < length:
        hasher = HMAC(master_key)
        hasher.update(context_bytes)
        hasher.update(counter.to_bytes(4, "big"))
        derived.extend(hasher.digest())
        counter += 1
    return bytes(derived[:length])
