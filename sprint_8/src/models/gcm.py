"""Реализация AES-GCM (NIST SP 800-38D): GHASH в GF(2^128), GCTR, тег 16 байт."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from hmac import compare_digest

from Crypto.Cipher import AES

from ..aead import AuthenticationError
from ..csprng import generate_random_bytes
from .common import AES128_KEY_SIZE, BLOCK_SIZE, CryptoError, check_key, xor_bytes

_R = 0xE1000000000000000000000000000000
_ZERO_BLOCK = b"\x00" * BLOCK_SIZE


def _gf_mul(x: int, y: int) -> int:
    """Умножить два элемента GF(2^128) по многочлену x^128+x^7+x^2+x+1."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return z


def _inc32(block: bytes) -> bytes:
    """Увеличить младшие 32 бита блока счётчика по модулю 2^32."""
    prefix = block[:12]
    counter = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return prefix + counter.to_bytes(4, "big")


class GCM:
    """Класс AES-GCM с nonce 12 байт (или произвольным), AAD и тегом 16 байт."""
    nonce_size = 12
    tag_size = 16

    def __init__(self, key: bytes, nonce: bytes | None = None) -> None:
        """Инициализировать GCM: проверить ключ/nonce, вычислить H и таблицы."""
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("key must be bytes-like")
        key = bytes(key)
        check_key(key)
        if len(key) != AES128_KEY_SIZE:
            raise CryptoError(f"AES-128 key must be {AES128_KEY_SIZE} bytes")

        if nonce is None:
            self._explicit_nonce: bytes | None = None
            self.nonce = generate_random_bytes(self.nonce_size)
        else:
            if not isinstance(nonce, (bytes, bytearray, memoryview)):
                raise TypeError("nonce must be bytes-like")
            nonce = bytes(nonce)
            if not nonce:
                raise CryptoError("nonce must not be empty")
            self._explicit_nonce = nonce
            self.nonce = nonce

        self.key = key
        self._aes = AES.new(key, AES.MODE_ECB)
        self._h = int.from_bytes(self._aes.encrypt(_ZERO_BLOCK), "big")
        self._build_tables()

    def _build_tables(self) -> None:
        """Построить предвычисленные таблицы умножения на H в GF(2^128)."""
        h = self._h
        basis = [_gf_mul(1 << bit, h) for bit in range(128)]
        tables = []
        for j in range(16):
            table = [0] * 256
            base = 8 * (15 - j)
            for value in range(1, 256):
                lowbit = value & -value
                bit_index = lowbit.bit_length() - 1
                table[value] = table[value ^ lowbit] ^ basis[base + bit_index]
            tables.append(table)
        self._tables = tables

    def _mul_h(self, x: int) -> int:
        """Умножить x на H с использованием предвычисленных таблиц."""
        raw = x.to_bytes(BLOCK_SIZE, "big")
        result = 0
        tables = self._tables
        for j in range(16):
            result ^= tables[j][raw[j]]
        return result

    @staticmethod
    def _mult_gf(x: int, y: int) -> int:
        """Умножить два элемента GF(2^128) (статическая обёртка над _gf_mul)."""
        return _gf_mul(x, y)

    @staticmethod
    def _aad_chunks(aad: bytes | Iterable[bytes]) -> Iterator[bytes]:
        """Нормализовать AAD (bytes-like или итератор чанков) в итератор bytes."""
        if isinstance(aad, (bytes, bytearray, memoryview)):
            data = bytes(aad)
            if data:
                yield data
            return
        try:
            chunks = iter(aad)
        except TypeError:
            raise TypeError(
                "aad must be bytes-like or an iterable of bytes-like chunks"
            ) from None
        for chunk in chunks:
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError("aad chunks must be bytes-like")
            data = bytes(chunk)
            if data:
                yield data

    def _ghash(self, aad: bytes | Iterable[bytes], ciphertext: bytes) -> int:
        """Вычислить GHASH(aad || ciphertext) с потоковой обработкой чанков AAD."""
        y = 0
        pending = b""
        aad_len = 0
        for chunk in self._aad_chunks(aad):
            aad_len += len(chunk)
            data = pending + chunk
            full = len(data) - (len(data) % BLOCK_SIZE)
            for offset in range(0, full, BLOCK_SIZE):
                block = data[offset:offset + BLOCK_SIZE]
                y = self._mul_h(y ^ int.from_bytes(block, "big"))
            pending = data[full:]
        if pending:
            block = pending + b"\x00" * (BLOCK_SIZE - len(pending))
            y = self._mul_h(y ^ int.from_bytes(block, "big"))
        for offset in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[offset:offset + BLOCK_SIZE]
            if len(block) < BLOCK_SIZE:
                block = block + b"\x00" * (BLOCK_SIZE - len(block))
            y = self._mul_h(y ^ int.from_bytes(block, "big"))
        length_block = (
            ((aad_len * 8) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            + ((len(ciphertext) * 8) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
        )
        return self._mul_h(y ^ int.from_bytes(length_block, "big"))

    def _j0(self, nonce: bytes) -> bytes:
        """Вычислить начальный счётчик J0 по nonce (12 байт или GHASH)."""
        if len(nonce) == 12:
            return nonce + b"\x00\x00\x00\x01"
        padded = nonce + b"\x00" * ((BLOCK_SIZE - len(nonce) % BLOCK_SIZE) % BLOCK_SIZE)
        data = padded + b"\x00" * 8 + (len(nonce) * 8).to_bytes(8, "big")
        y = 0
        for offset in range(0, len(data), BLOCK_SIZE):
            block = data[offset:offset + BLOCK_SIZE]
            y = self._mul_h(y ^ int.from_bytes(block, "big"))
        return y.to_bytes(BLOCK_SIZE, "big")

    def _gctr(self, icb: bytes, data: bytes) -> bytes:
        """Применить GCTR (AES-CTR) к данным с начальным счётчиком icb."""
        if not data:
            return b""
        out = bytearray()
        counter = icb
        for offset in range(0, len(data), BLOCK_SIZE):
            block = data[offset:offset + BLOCK_SIZE]
            keystream = self._aes.encrypt(counter)
            out.extend(xor_bytes(block, keystream[:len(block)]))
            counter = _inc32(counter)
        return bytes(out)

    def _tag(
        self, j0: bytes, aad: bytes | Iterable[bytes], ciphertext: bytes
    ) -> bytes:
        """Вычислить тег GCM: GHASH(aad, ciphertext) XOR AES(J0)."""
        s = self._ghash(aad, ciphertext).to_bytes(BLOCK_SIZE, "big")
        e = self._aes.encrypt(j0)
        return xor_bytes(s, e)

    def encrypt(
        self, plaintext: bytes, aad: bytes | Iterable[bytes] = b""
    ) -> bytes:
        """Зашифровать plaintext с AAD и вернуть nonce || ciphertext || tag."""
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise TypeError("plaintext must be bytes-like")
        plaintext = bytes(plaintext)
        if self._explicit_nonce is None:
            self.nonce = generate_random_bytes(self.nonce_size)
        j0 = self._j0(self.nonce)
        ciphertext = self._gctr(_inc32(j0), plaintext)
        tag = self._tag(j0, aad, ciphertext)
        return self.nonce + ciphertext + tag

    def decrypt(self, data: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes:
        """Проверить тег и расшифровать GCM-контейнер; при ошибке AuthenticationError."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        data = bytes(data)

        if self._explicit_nonce is not None:
            nonce = self._explicit_nonce
            if not data.startswith(nonce):
                raise AuthenticationError(
                    "Authentication failed: nonce mismatch"
                )
            body = data[len(nonce):]
        else:
            if len(data) < self.nonce_size + self.tag_size:
                raise AuthenticationError(
                    "Authentication failed: data is too short"
                )
            nonce = data[:self.nonce_size]
            body = data[self.nonce_size:]

        if len(body) < self.tag_size:
            raise AuthenticationError(
                "Authentication failed: data is too short"
            )
        ciphertext = body[:-self.tag_size]
        tag = body[-self.tag_size:]
        j0 = self._j0(nonce)
        expected = self._tag(j0, aad, ciphertext)
        if not compare_digest(expected, tag):
            raise AuthenticationError(
                "Authentication failed: AAD mismatch or ciphertext tampered"
            )
        return self._gctr(_inc32(j0), ciphertext)
