"""Тесты: hash avalanche."""

from __future__ import annotations

import unittest

from sprint_8.src.hash.sha256 import SHA256
from sprint_8.src.hash.sha3_256 import SHA3_256


class AvalancheTest(unittest.TestCase):
    def test_avalanche_effect(self) -> None:
        original = b"Hello, world!"
        flipped_first_bit = bytes([original[0] ^ 1]) + original[1:]
        variants = (
            b"Hello, world?",
            flipped_first_bit,
            original[:-1] + bytes([original[-1] ^ 0x80]),
        )
        for cls in (SHA256, SHA3_256):
            first = bytes.fromhex(cls.hash(original))
            for index, variant in enumerate(variants):
                with self.subTest(algorithm=cls.name, variant=index):
                    second = bytes.fromhex(cls.hash(variant))
                    diff = sum((a ^ b).bit_count() for a, b in zip(first, second))
                    self.assertGreater(diff, 100)
                    self.assertLess(diff, 156)


if __name__ == "__main__":
    unittest.main()
