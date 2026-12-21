"""Общие проверки и помощники для режимов AES-128."""

from __future__ import annotations

BLOCK_SIZE = 16  # AES всегда работает с блоком 16 байт
AES128_KEY_SIZE = 16


class CryptoError(Exception):
    """Ошибка криптографической обработки данных."""


def check_key(key: bytes) -> None:

    """Проверить, что ключ — bytes-like длины 16 байт."""
    if len(key) != AES128_KEY_SIZE:
        raise CryptoError(
            f"AES-128 key must be {AES128_KEY_SIZE} bytes, got {len(key)}"
        )


def check_iv(iv: bytes) -> None:

    """Проверить, что IV — bytes-like длины 16 байт."""
    if len(iv) != BLOCK_SIZE:
        raise CryptoError(f"IV must be {BLOCK_SIZE} bytes, got {len(iv)}")


def pkcs7_pad(data: bytes) -> bytes:

    """Дополнить данные по PKCS#7 до размера блока."""
    data = bytes(data)
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes) -> bytes:

    """Проверить и снять дополнение PKCS#7."""
    data = bytes(data)
    if not data or len(data) % BLOCK_SIZE != 0:
        raise CryptoError(
            "padded data length must be a non-zero multiple of 16 bytes"
        )

    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise CryptoError(f"invalid PKCS#7 padding length: {pad_len}")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise CryptoError("invalid PKCS#7 padding bytes")
    return data[:-pad_len]


def xor_bytes(left: bytes, right: bytes) -> bytes:

    """Побайтово сложить два bytes одинаковой длины по XOR."""
    if len(left) != len(right):
        raise ValueError("xor_bytes requires equal lengths")
    return bytes(a ^ b for a, b in zip(left, right))
