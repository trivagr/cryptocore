"""Режим OFB."""

from __future__ import annotations

from Crypto.Cipher import AES

from .common import BLOCK_SIZE, check_iv, check_key, xor_bytes


def ofb_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать/расшифровать данные в OFB с 16-байтным IV."""
    check_key(key)
    check_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = bytes(iv)

    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        feedback = cipher.encrypt(feedback)
        block = data[offset:offset + BLOCK_SIZE]
        out.extend(xor_bytes(block, feedback[:len(block)]))
    return bytes(out)


def ofb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать данные в режиме OFB."""
    return ofb_crypt(data, key, iv)


def ofb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Расшифровать данные в режиме OFB."""
    return ofb_crypt(data, key, iv)
