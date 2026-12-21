"""Генерация и разбор 16-байтного вектора инициализации (IV)."""

from __future__ import annotations

from .csprng import generate_random_bytes
from .models.common import BLOCK_SIZE, CryptoError

IV_SIZE = BLOCK_SIZE  # 16 байт


class IVError(CryptoError):
    """Ошибка, связанная с вектором инициализации."""


def generate_iv() -> bytes:
    """Сгенерировать случайный 16-байтный IV через CSPRNG."""
    return generate_random_bytes(IV_SIZE)


def prepend_iv(iv: bytes, ciphertext: bytes) -> bytes:
    """Добавить IV в начало данных."""
    if len(iv) != IV_SIZE:
        raise IVError(f"IV must be {IV_SIZE} bytes, got {len(iv)}")
    return bytes(iv) + bytes(ciphertext)


def split_iv(data: bytes) -> tuple[bytes, bytes]:

    """Разделить данные на IV (первые 16 байт) и остаток."""
    data = bytes(data)
    if len(data) < IV_SIZE:
        raise IVError(
            f"ciphertext file is too short: expected at least {IV_SIZE} "
            f"bytes for IV, got {len(data)}"
        )
    return data[:IV_SIZE], data[IV_SIZE:]
