"""Реализация SHA3-256 (FIPS 202, Keccak) с нуля."""

from __future__ import annotations

import struct

_RATE = 136
_MASK = 0xFFFFFFFFFFFFFFFF

_RC = (
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008,
)

_ROT = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

_PI = tuple(
    (idx // 5) + 5 * ((2 * (idx % 5) + 3 * (idx // 5)) % 5)
    for idx in range(25)
)
_N1 = tuple((((idx % 5) + 1) % 5) + 5 * (idx // 5) for idx in range(25))
_N2 = tuple((((idx % 5) + 2) % 5) + 5 * (idx // 5) for idx in range(25))


def _keccak_f1600(state: list[int]) -> None:
    """Выполнить перестановку Keccak-f[1600] над состоянием из 25 слов."""
    mask = _MASK
    for rc in _RC:
        c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20]
        c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21]
        c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22]
        c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23]
        c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24]
        d0 = c4 ^ (((c1 << 1) | (c1 >> 63)) & mask)
        d1 = c0 ^ (((c2 << 1) | (c2 >> 63)) & mask)
        d2 = c1 ^ (((c3 << 1) | (c3 >> 63)) & mask)
        d3 = c2 ^ (((c4 << 1) | (c4 >> 63)) & mask)
        d4 = c3 ^ (((c0 << 1) | (c0 >> 63)) & mask)
        state[0] ^= d0
        state[5] ^= d0
        state[10] ^= d0
        state[15] ^= d0
        state[20] ^= d0
        state[1] ^= d1
        state[6] ^= d1
        state[11] ^= d1
        state[16] ^= d1
        state[21] ^= d1
        state[2] ^= d2
        state[7] ^= d2
        state[12] ^= d2
        state[17] ^= d2
        state[22] ^= d2
        state[3] ^= d3
        state[8] ^= d3
        state[13] ^= d3
        state[18] ^= d3
        state[23] ^= d3
        state[4] ^= d4
        state[9] ^= d4
        state[14] ^= d4
        state[19] ^= d4
        state[24] ^= d4

        b = [0] * 25
        for idx in range(25):
            v = state[idx]
            n = _ROT[idx]
            b[_PI[idx]] = ((v << n) | (v >> (64 - n))) & mask
        for idx in range(25):
            state[idx] = b[idx] ^ ((~b[_N1[idx]]) & b[_N2[idx]])

        state[0] ^= rc


class SHA3_256:
    """Класс потокового вычисления SHA3-256."""
    name = "sha3-256"
    digest_size = 32
    block_size = _RATE

    def __init__(self) -> None:
        """Инициализировать нулевое состояние губки Keccak."""
        self._state = [0] * 25
        self._buffer = bytearray()

    def _absorb(self, block: bytes) -> None:
        """Впитать блок rate-размера в состояние губки."""
        lanes = struct.unpack("<17Q", block)
        state = self._state
        for i in range(17):
            state[i] ^= lanes[i]
        _keccak_f1600(state)

    def update(self, message: bytes) -> None:
        """Добавить данные в губку с учётом границ rate."""
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        data = bytes(message)
        buffer = self._buffer
        buffer.extend(data)
        offset = 0
        while offset + _RATE <= len(buffer):
            self._absorb(bytes(buffer[offset:offset + _RATE]))
            offset += _RATE
        if offset:
            del buffer[:offset]

    def digest(self) -> bytes:
        """Вернуть 32-байтный дайджест SHA3-256, не изменяя состояние."""
        state = self._state.copy()
        padded = bytearray(self._buffer)
        padded.append(0x06)
        while len(padded) % _RATE != 0:
            padded.append(0)
        padded[-1] |= 0x80

        for offset in range(0, len(padded), _RATE):
            block = bytes(padded[offset:offset + _RATE])
            lanes = struct.unpack("<17Q", block)
            for i in range(17):
                state[i] ^= lanes[i]
            _keccak_f1600(state)

        return struct.pack("<4Q", state[0], state[1], state[2], state[3])

    def hexdigest(self) -> str:
        """Вернуть hex-представление дайджеста."""
        return self.digest().hex()

    @classmethod
    def hash(cls, data: bytes) -> str:
        """Вычислить SHA3-256 от data и вернуть hex-строку."""
        instance = cls()
        instance.update(data)
        return instance.hexdigest()
