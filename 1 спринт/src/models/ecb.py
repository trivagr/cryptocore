from __future__ import annotations

from Crypto.Cipher import AES

BLOCK_SIZE = 16  # AES всегда работает с блоком 16 байт
AES128_KEY_SIZE = 16


class CryptoError(Exception):
    """Ошибка криптографической обработки данных."""


def pkcs7_pad(data: bytes) -> bytes:
    """Паддинг"""

    data = bytes(data)
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes) -> bytes:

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


def _check_key(key: bytes) -> None:
    """Проверка ключа"""

    if len(key) != AES128_KEY_SIZE:
        raise CryptoError(
            f"AES-128 key must be {AES128_KEY_SIZE} bytes, got {len(key)}"
        )


def ecb_encrypt(data: bytes, key: bytes) -> bytes:

    _check_key(key)
    cipher = AES.new(key, AES.MODE_ECB)
    padded = pkcs7_pad(data)
    return b"".join(
        cipher.encrypt(padded[offset:offset + BLOCK_SIZE])
        for offset in range(0, len(padded), BLOCK_SIZE)
    )


def ecb_decrypt(data: bytes, key: bytes) -> bytes:

    _check_key(key)
    data = bytes(data)
    if not data or len(data) % BLOCK_SIZE != 0:
        raise CryptoError(
            f"ciphertext length must be a non-zero multiple of {BLOCK_SIZE} bytes"
        )

    cipher = AES.new(key, AES.MODE_ECB)
    padded = b"".join(
        cipher.decrypt(data[offset:offset + BLOCK_SIZE])
        for offset in range(0, len(data), BLOCK_SIZE)
    )
    return pkcs7_unpad(padded)
