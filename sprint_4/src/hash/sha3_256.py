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


def _rotl(x: int, n: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (64 - n))) & _MASK


def _keccak_f1600(state: list[int]) -> None:
    for rc in _RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [
            c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for x in range(5)
        ]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x + 5 * y] ^= dx

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[idx], _ROT[idx])

        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                b1 = b[((x + 1) % 5) + 5 * y]
                b2 = b[((x + 2) % 5) + 5 * y]
                state[idx] = b[idx] ^ ((~b1) & b2)

        state[0] ^= rc


class SHA3_256:
    name = "sha3-256"
    digest_size = 32
    block_size = _RATE

    def __init__(self) -> None:
        self._state = [0] * 25
        self._buffer = bytearray()

    def _absorb(self, block: bytes) -> None:
        lanes = struct.unpack("<17Q", block)
        state = self._state
        for i in range(17):
            state[i] ^= lanes[i]
        _keccak_f1600(state)

    def update(self, message: bytes) -> None:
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
        return self.digest().hex()

    @classmethod
    def hash(cls, data: bytes) -> str:
        instance = cls()
        instance.update(data)
        return instance.hexdigest()
