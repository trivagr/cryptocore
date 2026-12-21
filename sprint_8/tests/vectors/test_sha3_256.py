"""Тесты: sha3 256."""

from __future__ import annotations

import hashlib
import unittest

from sprint_8.src.hash.sha3_256 import SHA3_256


class Sha3_256VectorsTest(unittest.TestCase):
    def test_nist_vectors(self) -> None:
        vectors = (
            (b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
            (b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
            ),
        )
        for data, expected in vectors:
            with self.subTest(length=len(data)):
                self.assertEqual(SHA3_256.hash(data), expected)

    def test_empty_input(self) -> None:
        self.assertEqual(
            SHA3_256.hash(b""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        )

    def test_million_a(self) -> None:
        self.assertEqual(
            SHA3_256.hash(b"a" * 1_000_000),
            "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
        )

    def test_hexdigest_is_lowercase_hex(self) -> None:
        value = SHA3_256().hexdigest()
        self.assertEqual(len(value), 64)
        self.assertEqual(value, value.lower())
        int(value, 16)

    def test_streaming_matches_hashlib(self) -> None:
        for length in (0, 1, 100, 134, 135, 136, 137, 271, 272, 273, 1000, 8193):
            data = bytes((i * 37) % 256 for i in range(length))
            expected = hashlib.sha3_256(data).hexdigest()
            for chunk in (1, 7, 136, 137, 1024):
                with self.subTest(length=length, chunk=chunk):
                    hasher = SHA3_256()
                    for offset in range(0, len(data), chunk):
                        hasher.update(data[offset:offset + chunk])
                    self.assertEqual(hasher.hexdigest(), expected)

    def test_digest_is_non_destructive(self) -> None:
        hasher = SHA3_256()
        hasher.update(b"ab")
        self.assertEqual(hasher.hexdigest(), hashlib.sha3_256(b"ab").hexdigest())
        hasher.update(b"c")
        self.assertEqual(hasher.hexdigest(), hashlib.sha3_256(b"abc").hexdigest())

    def test_update_rejects_non_bytes(self) -> None:
        with self.assertRaises(TypeError):
            SHA3_256().update("abc")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
