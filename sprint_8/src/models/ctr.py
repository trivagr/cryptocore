"""Режим CTR (потоковый шифр на основе AES-ECB)."""

from __future__ import annotations

from Crypto.Cipher import AES

from .common import BLOCK_SIZE, check_iv, check_key, xor_bytes

_COUNTER_SPACE = 1 << (8 * BLOCK_SIZE)


def ctr_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать/расшифровать данные в CTR с 16-байтным IV."""
    check_key(key)
    check_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    counter = int.from_bytes(iv, "big")

    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        counter_block = counter.to_bytes(BLOCK_SIZE, "big")
        keystream = cipher.encrypt(counter_block)
        block = data[offset:offset + BLOCK_SIZE]
        out.extend(xor_bytes(block, keystream[:len(block)]))
        counter = (counter + 1) % _COUNTER_SPACE
    return bytes(out)


def ctr_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Зашифровать данные в режиме CTR."""
    return ctr_crypt(data, key, iv)


def ctr_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:

    """Расшифровать данные в режиме CTR."""
    return ctr_crypt(data, key, iv)
