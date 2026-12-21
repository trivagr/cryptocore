"""Режим CBC с дополнением PKCS#7."""

from __future__ import annotations

from Crypto.Cipher import AES

from .common import (
    BLOCK_SIZE,
    CryptoError,
    check_iv,
    check_key,
    pkcs7_pad,
    pkcs7_unpad,
    xor_bytes,
)


def cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать данные в CBC с PKCS#7 и 16-байтным IV."""
    check_key(key)
    check_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    previous = bytes(iv)
    padded = pkcs7_pad(data)

    out = bytearray()
    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset:offset + BLOCK_SIZE]
        encrypted = cipher.encrypt(xor_bytes(block, previous))
        out.extend(encrypted)
        previous = encrypted
    return bytes(out)


def cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Расшифровать CBC-данные и снять PKCS#7."""
    check_key(key)
    check_iv(iv)

    data = bytes(data)
    if not data or len(data) % BLOCK_SIZE != 0:
        raise CryptoError(
            f"ciphertext length must be a non-zero multiple of {BLOCK_SIZE} bytes"
        )

    cipher = AES.new(key, AES.MODE_ECB)
    previous = bytes(iv)

    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]
        decrypted = cipher.decrypt(block)
        out.extend(xor_bytes(decrypted, previous))
        previous = block
    return pkcs7_unpad(bytes(out))
