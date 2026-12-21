"""Тесты: gcm large aad."""

from __future__ import annotations

import tracemalloc
import unittest

from Crypto.Cipher import AES

from sprint_8.src.aead import AuthenticationError
from sprint_8.src.models.gcm import GCM

MIB = 1024 * 1024


class GcmLargeAadTest(unittest.TestCase):
    KEY = bytes((i * 19 + 1) % 256 for i in range(16))
    NONCE = bytes((i * 23 + 9) % 256 for i in range(12))
    PLAINTEXT = b"large associated data streaming test"
    CHUNK = bytes((i * 31 + 7) % 256 for i in range(65536))

    def aad_chunks(self, total_size: int):
        remaining = total_size
        while remaining > 0:
            size = min(len(self.CHUNK), remaining)
            yield self.CHUNK[:size]
            remaining -= size

    def test_large_aad_streamed_in_chunks_with_bounded_memory(self) -> None:
        total_size = 2 * MIB
        tracemalloc.start()
        encrypted = GCM(self.KEY, self.NONCE).encrypt(
            self.PLAINTEXT, self.aad_chunks(total_size)
        )
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        self.assertLess(peak, 1 * MIB)
        self.assertLess(current, 1 * MIB)
        self.assertEqual(len(encrypted), 12 + len(self.PLAINTEXT) + 16)

        reference = AES.new(self.KEY, AES.MODE_GCM, nonce=self.NONCE)
        for piece in self.aad_chunks(total_size):
            reference.update(piece)
        ref_ct, ref_tag = reference.encrypt_and_digest(self.PLAINTEXT)
        self.assertEqual(encrypted[12:], ref_ct + ref_tag)

        decrypted = GCM(self.KEY, self.NONCE).decrypt(
            encrypted, self.aad_chunks(total_size)
        )
        self.assertEqual(decrypted, self.PLAINTEXT)

        with self.assertRaises(AuthenticationError):
            GCM(self.KEY, self.NONCE).decrypt(
                encrypted, iter([b"wrong", b"aad"])
            )

    def test_large_aad_16_mib_matches_pycryptodome(self) -> None:
        total_size = 16 * MIB
        encrypted = GCM(self.KEY, self.NONCE).encrypt(
            self.PLAINTEXT, self.aad_chunks(total_size)
        )
        reference = AES.new(self.KEY, AES.MODE_GCM, nonce=self.NONCE)
        for piece in self.aad_chunks(total_size):
            reference.update(piece)
        ref_ct, ref_tag = reference.encrypt_and_digest(self.PLAINTEXT)
        self.assertEqual(encrypted, self.NONCE + ref_ct + ref_tag)
        decrypted = GCM(self.KEY, self.NONCE).decrypt(
            encrypted, self.aad_chunks(total_size)
        )
        self.assertEqual(decrypted, self.PLAINTEXT)

    def test_one_shot_chunk_iterable_is_consumed_completely(self) -> None:
        chunk = b"\x00" * 4096

        class CountingChunks:
            def __init__(self, count: int) -> None:
                self.count = count
                self.seen = 0

            def __iter__(self):
                for _ in range(self.count):
                    self.seen += 1
                    yield chunk

        source = CountingChunks(512)
        encrypted = GCM(self.KEY, self.NONCE).encrypt(b"", source)
        self.assertEqual(source.seen * len(chunk), 2 * MIB)
        self.assertEqual(len(encrypted), 12 + 16)
        self.assertEqual(
            GCM(self.KEY, self.NONCE).decrypt(encrypted, CountingChunks(512)),
            b"",
        )


if __name__ == "__main__":
    unittest.main()
