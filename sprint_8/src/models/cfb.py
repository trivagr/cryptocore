"""Режим CFB-128."""

from __future__ import annotations

from Crypto.Cipher import AES

from .common import BLOCK_SIZE, check_iv, check_key, xor_bytes


def cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать данные в CFB-128 с 16-байтным IV."""
    check_key(key)
    check_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = bytes(iv)

    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)
        encrypted = xor_bytes(block, keystream[:len(block)])
        out.extend(encrypted)
        if len(encrypted) == BLOCK_SIZE:
            feedback = encrypted
    return bytes(out)


def cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Расшифровать данные в CFB-128 с 16-байтным IV."""
    check_key(key)
    check_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = bytes(iv)

    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)
        out.extend(xor_bytes(block, keystream[:len(block)]))
        if len(block) == BLOCK_SIZE:
            feedback = block
    return bytes(out)
