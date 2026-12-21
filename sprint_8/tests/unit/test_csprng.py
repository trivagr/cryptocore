"""Тесты: csprng."""

from __future__ import annotations

import unittest
from unittest import mock

from sprint_8.src.csprng import CSPRNGError, generate_random_bytes
from sprint_8.src.iv import IV_SIZE, generate_iv
from sprint_8.src.models.common import CryptoError


class CSPRNGTest(unittest.TestCase):
    def test_generated_length(self) -> None:
        for size in (0, 1, 16, 32, 1024):
            with self.subTest(size=size):
                self.assertEqual(len(generate_random_bytes(size)), size)

    def test_output_is_not_constant(self) -> None:
        self.assertNotEqual(generate_random_bytes(32), generate_random_bytes(32))

    def test_generate_iv_has_block_size_and_varies(self) -> None:
        iv1 = generate_iv()
        iv2 = generate_iv()
        self.assertEqual(len(iv1), IV_SIZE)
        self.assertEqual(len(iv2), IV_SIZE)
        self.assertNotEqual(iv1, iv2)

    def test_1000_generated_keys_are_unique(self) -> None:
        keys = {generate_random_bytes(16) for _ in range(1000)}
        self.assertEqual(len(keys), 1000)

    def test_hamming_weight_near_half(self) -> None:
        samples = 200
        key_size = 16
        total_ones = 0
        for _ in range(samples):
            key = generate_random_bytes(key_size)
            total_ones += sum(byte.bit_count() for byte in key)
        total_bits = samples * key_size * 8
        mean = total_ones / total_bits
        self.assertGreater(mean, 0.45)
        self.assertLess(mean, 0.55)

    def test_negative_size_rejected(self) -> None:
        with self.assertRaises(ValueError):
            generate_random_bytes(-1)

    def test_non_integer_size_rejected(self) -> None:
        with self.assertRaises(ValueError):
            generate_random_bytes("16")  # type: ignore[arg-type]

    def test_os_urandom_error_is_wrapped(self) -> None:
        with mock.patch("os.urandom", side_effect=OSError("entropy source failure")):
            with self.assertRaises(CSPRNGError) as ctx:
                generate_random_bytes(16)
        self.assertIn("failed to generate 16 random bytes", str(ctx.exception))

    def test_csprng_error_is_crypto_error(self) -> None:
        self.assertTrue(issubclass(CSPRNGError, CryptoError))


if __name__ == "__main__":
    unittest.main()
