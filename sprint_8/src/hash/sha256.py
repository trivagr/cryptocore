"""Реализация SHA-256 (FIPS 180-4) с нуля."""

from __future__ import annotations

import struct

_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_MASK = 0xFFFFFFFF


class SHA256:
    """Класс потокового вычисления SHA-256."""
    name = "sha256"
    digest_size = 32
    block_size = 64

    def __init__(self) -> None:
        """Инициализировать состояние SHA-256 начальными константами."""
        self.h = [
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
        ]
        self.k = _K
        self._buffer = bytearray()
        self._length = 0

    @staticmethod
    def padding(message: bytes) -> bytes:
        """Дополнить сообщение по схеме padding SHA-256."""
        message = bytes(message)
        bit_len = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
        pad_len = (56 - (len(message) + 1)) % 64
        return message + b"\x80" + b"\x00" * pad_len + struct.pack(">Q", bit_len)

    def _compress(self, block: bytes) -> None:
        """Выполнить сжатие одного 64-байтного блока SHA-256."""
        w = list(struct.unpack(">16I", block))
        w.extend([0] * 48)
        for i in range(16, 64):
            x = w[i - 15]
            s0 = (
                (((x >> 7) | (x << 25)) & _MASK)
                ^ (((x >> 18) | (x << 14)) & _MASK)
                ^ (x >> 3)
            )
            y = w[i - 2]
            s1 = (
                (((y >> 17) | (y << 15)) & _MASK)
                ^ (((y >> 19) | (y << 13)) & _MASK)
                ^ (y >> 10)
            )
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK

        a, b, c, d, e, f, g, h = self.h
        k = self.k
        for i in range(64):
            s1 = (
                (((e >> 6) | (e << 26)) & _MASK)
                ^ (((e >> 11) | (e << 21)) & _MASK)
                ^ (((e >> 25) | (e << 7)) & _MASK)
            )
            ch = (e & f) ^ ((~e) & g)
            t1 = (h + s1 + ch + k[i] + w[i]) & _MASK
            s0 = (
                (((a >> 2) | (a << 30)) & _MASK)
                ^ (((a >> 13) | (a << 19)) & _MASK)
                ^ (((a >> 22) | (a << 10)) & _MASK)
            )
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & _MASK
            h, g, f, e, d, c, b, a = (
                g,
                f,
                e,
                (d + t1) & _MASK,
                c,
                b,
                a,
                (t1 + t2) & _MASK,
            )

        hh = self.h
        hh[0] = (hh[0] + a) & _MASK
        hh[1] = (hh[1] + b) & _MASK
        hh[2] = (hh[2] + c) & _MASK
        hh[3] = (hh[3] + d) & _MASK
        hh[4] = (hh[4] + e) & _MASK
        hh[5] = (hh[5] + f) & _MASK
        hh[6] = (hh[6] + g) & _MASK
        hh[7] = (hh[7] + h) & _MASK

    def process_block(self, block: bytes) -> None:
        """Обработать один 64-байтный блок."""
        block = bytes(block)
        if len(block) != 64:
            raise ValueError("SHA-256 block must be exactly 64 bytes")
        self._compress(block)

    def update(self, message: bytes) -> None:
        """Добавить данные в буфер хеширования."""
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        data = bytes(message)
        self._length += len(data)

        if self._buffer:
            need = 64 - len(self._buffer)
            if len(data) < need:
                self._buffer.extend(data)
                return
            self._buffer.extend(data[:need])
            self._compress(bytes(self._buffer))
            self._buffer.clear()
            data = data[need:]

        full_end = len(data) - (len(data) % 64)
        for offset in range(0, full_end, 64):
            self._compress(data[offset:offset + 64])
        if full_end < len(data):
            self._buffer.extend(data[full_end:])

    def digest(self) -> bytes:
        """Вернуть 32-байтный дайджест, не изменяя состояние."""
        tail = bytearray(self._buffer)
        bit_len = (self._length * 8) & 0xFFFFFFFFFFFFFFFF
        tail.append(0x80)
        while len(tail) % 64 != 56:
            tail.append(0)
        tail.extend(struct.pack(">Q", bit_len))

        state = self.h.copy()
        for offset in range(0, len(tail), 64):
            block = bytes(tail[offset:offset + 64])
            w = list(struct.unpack(">16I", block))
            w.extend([0] * 48)
            for i in range(16, 64):
                x = w[i - 15]
                s0 = (
                    (((x >> 7) | (x << 25)) & _MASK)
                    ^ (((x >> 18) | (x << 14)) & _MASK)
                    ^ (x >> 3)
                )
                y = w[i - 2]
                s1 = (
                    (((y >> 17) | (y << 15)) & _MASK)
                    ^ (((y >> 19) | (y << 13)) & _MASK)
                    ^ (y >> 10)
                )
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK

            a, b, c, d, e, f, g, h = state
            k = self.k
            for i in range(64):
                s1 = (
                    (((e >> 6) | (e << 26)) & _MASK)
                    ^ (((e >> 11) | (e << 21)) & _MASK)
                    ^ (((e >> 25) | (e << 7)) & _MASK)
                )
                ch = (e & f) ^ ((~e) & g)
                t1 = (h + s1 + ch + k[i] + w[i]) & _MASK
                s0 = (
                    (((a >> 2) | (a << 30)) & _MASK)
                    ^ (((a >> 13) | (a << 19)) & _MASK)
                    ^ (((a >> 22) | (a << 10)) & _MASK)
                )
                maj = (a & b) ^ (a & c) ^ (b & c)
                t2 = (s0 + maj) & _MASK
                h, g, f, e, d, c, b, a = (
                    g,
                    f,
                    e,
                    (d + t1) & _MASK,
                    c,
                    b,
                    a,
                    (t1 + t2) & _MASK,
                )

            state[0] = (state[0] + a) & _MASK
            state[1] = (state[1] + b) & _MASK
            state[2] = (state[2] + c) & _MASK
            state[3] = (state[3] + d) & _MASK
            state[4] = (state[4] + e) & _MASK
            state[5] = (state[5] + f) & _MASK
            state[6] = (state[6] + g) & _MASK
            state[7] = (state[7] + h) & _MASK

        return struct.pack(">8I", *state)

    def hexdigest(self) -> str:
        """Вернуть hex-представление дайджеста."""
        return self.digest().hex()

    @classmethod
    def hash(cls, data: bytes) -> str:
        """Вычислить SHA-256 от data и вернуть hex-строку."""
        instance = cls()
        instance.update(data)
        return instance.hexdigest()
