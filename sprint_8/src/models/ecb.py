"""Режим ECB с дополнением PKCS#7."""

from __future__ import annotations

from Crypto.Cipher import AES

from .common import (
    AES128_KEY_SIZE,
    BLOCK_SIZE,
    CryptoError,
    check_key,
    pkcs7_pad,
    pkcs7_unpad,
)



def ecb_encrypt(data: bytes, key: bytes) -> bytes:

    """Зашифровать данные в ECB с PKCS#7."""
    check_key(key)
    cipher = AES.new(key, AES.MODE_ECB)
    padded = pkcs7_pad(data)
    return b"".join(
        cipher.encrypt(padded[offset:offset + BLOCK_SIZE])
        for offset in range(0, len(padded), BLOCK_SIZE)
    )


def ecb_decrypt(data: bytes, key: bytes) -> bytes:

    """Расшифровать ECB-данные и снять PKCS#7."""
    check_key(key)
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
