from __future__ import annotations

import os

from .models.common import BLOCK_SIZE, CryptoError

IV_SIZE = BLOCK_SIZE  # 16 байт


class IVError(CryptoError):
    """Ошибка, связанная с вектором инициализации."""


def generate_iv() -> bytes:
    return os.urandom(IV_SIZE)


def prepend_iv(iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != IV_SIZE:
        raise IVError(f"IV must be {IV_SIZE} bytes, got {len(iv)}")
    return bytes(iv) + bytes(ciphertext)


def split_iv(data: bytes) -> tuple[bytes, bytes]:

    data = bytes(data)
    if len(data) < IV_SIZE:
        raise IVError(
            f"ciphertext file is too short: expected at least {IV_SIZE} "
            f"bytes for IV, got {len(data)}"
        )
    return data[:IV_SIZE], data[IV_SIZE:]
