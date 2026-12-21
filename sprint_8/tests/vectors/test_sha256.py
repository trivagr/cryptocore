"""Тесты: sha256."""

from __future__ import annotations

import hashlib
import unittest

from sprint_8.src.hash.sha256 import SHA256


class Sha256VectorsTest(unittest.TestCase):
    def test_nist_vectors(self) -> None:
        vectors = (
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        )
        for data, expected in vectors:
            with self.subTest(length=len(data)):
                self.assertEqual(SHA256.hash(data), expected)

    def test_empty_input(self) -> None:
        self.assertEqual(
            SHA256.hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_million_a(self) -> None:
        self.assertEqual(
            SHA256.hash(b"a" * 1_000_000),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        )

    def test_hexdigest_is_lowercase_hex(self) -> None:
        value = SHA256().hexdigest()
        self.assertEqual(len(value), 64)
        self.assertEqual(value, value.lower())
        int(value, 16)

    def test_streaming_matches_hashlib(self) -> None:
        for length in (0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1000, 8193):
            data = bytes((i * 37) % 256 for i in range(length))
            expected = hashlib.sha256(data).hexdigest()
            for chunk in (1, 7, 64, 65, 1024):
                with self.subTest(length=length, chunk=chunk):
                    hasher = SHA256()
                    for offset in range(0, len(data), chunk):
                        hasher.update(data[offset:offset + chunk])
                    self.assertEqual(hasher.hexdigest(), expected)

    def test_digest_is_non_destructive(self) -> None:
        hasher = SHA256()
        hasher.update(b"ab")
        self.assertEqual(hasher.hexdigest(), hashlib.sha256(b"ab").hexdigest())
        hasher.update(b"c")
        self.assertEqual(hasher.hexdigest(), hashlib.sha256(b"abc").hexdigest())

    def test_padding(self) -> None:
        for length in (0, 1, 55, 56, 63, 64, 65):
            with self.subTest(length=length):
                data = b"x" * length
                padded = SHA256.padding(data)
                self.assertEqual(len(padded) % 64, 0)
                self.assertEqual(padded[length], 0x80)
                self.assertEqual(int.from_bytes(padded[-8:], "big"), length * 8)

    def test_process_block_rejects_bad_length(self) -> None:
        with self.assertRaises(ValueError):
            SHA256().process_block(b"short")

    def test_update_rejects_non_bytes(self) -> None:
        with self.assertRaises(TypeError):
            SHA256().update("abc")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
