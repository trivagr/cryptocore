"""Тесты: iv."""

from __future__ import annotations

import unittest

from sprint_8.src.iv import IV_SIZE, IVError, generate_iv, prepend_iv, split_iv
from sprint_8.src.models.common import CryptoError


class IvTest(unittest.TestCase):
    def test_generate_iv_length_and_randomness(self) -> None:
        first = generate_iv()
        second = generate_iv()
        self.assertEqual(len(first), IV_SIZE)
        self.assertEqual(len(second), IV_SIZE)
        self.assertNotEqual(first, second)

    def test_prepend_and_split_round_trip(self) -> None:
        iv = bytes(range(16))
        ciphertext = bytes(range(50))
        packed = prepend_iv(iv, ciphertext)
        self.assertEqual(len(packed), 16 + len(ciphertext))
        self.assertEqual(packed[:16], iv)
        self.assertEqual(split_iv(packed), (iv, ciphertext))

    def test_split_short_file_rejected(self) -> None:
        with self.assertRaises(IVError):
            split_iv(b"123456789012345")  # 15 байт

    def test_prepend_bad_iv_rejected(self) -> None:
        with self.assertRaises(IVError):
            prepend_iv(b"short", b"data")

    def test_iv_error_is_crypto_error(self) -> None:
        self.assertTrue(issubclass(IVError, CryptoError))


if __name__ == "__main__":
    unittest.main()
