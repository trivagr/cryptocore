"""Тесты: ecb."""

from __future__ import annotations

import unittest

from sprint_8.src.models.ecb import (
    BLOCK_SIZE,
    CryptoError,
    ecb_decrypt,
    ecb_encrypt,
    pkcs7_pad,
    pkcs7_unpad,
)

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


FIPS_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_CIPHERTEXT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


class PaddingTest(unittest.TestCase):
    def test_empty_input_gets_full_padding_block(self) -> None:
        self.assertEqual(pkcs7_pad(b""), b"\x10" * BLOCK_SIZE)

    def test_aligned_input_gets_full_padding_block(self) -> None:
        data = b"a" * BLOCK_SIZE
        self.assertEqual(pkcs7_pad(data), data + b"\x10" * BLOCK_SIZE)

    def test_pad_unpad_round_trip(self) -> None:
        for length in (0, 1, 15, 16, 17, 100):
            with self.subTest(length=length):
                data = b"x" * length
                self.assertEqual(pkcs7_unpad(pkcs7_pad(data)), data)

    def test_padding_length_out_of_range(self) -> None:
        with self.assertRaises(CryptoError):
            pkcs7_unpad(b"\x11" * BLOCK_SIZE)

    def test_inconsistent_padding_bytes(self) -> None:
        with self.assertRaises(CryptoError):
            pkcs7_unpad(b"\x00" * 15 + b"\x02")


class EcbTest(unittest.TestCase):
    def test_first_block_matches_fips197(self) -> None:
        # ecb_encrypt добавляет padding, поэтому проверяем первый блок.
        result = ecb_encrypt(FIPS_PLAINTEXT, KEY)
        self.assertEqual(result[:BLOCK_SIZE], FIPS_CIPHERTEXT)

    def test_empty_input_encrypts_to_one_block(self) -> None:
        self.assertEqual(len(ecb_encrypt(b"", KEY)), BLOCK_SIZE)

    def test_ciphertext_length_is_multiple_of_block(self) -> None:
        for length in (0, 1, 15, 16, 17, 255, 1000):
            with self.subTest(length=length):
                data = bytes(length)
                ciphertext = ecb_encrypt(data, KEY)
                self.assertEqual(len(ciphertext) % BLOCK_SIZE, 0)

    def test_round_trip(self) -> None:
        for length in (0, 1, 15, 16, 17, 255, 1000):
            with self.subTest(length=length):
                data = bytes((i * 7) % 256 for i in range(length))
                self.assertEqual(ecb_decrypt(ecb_encrypt(data, KEY), KEY), data)

    def test_decrypt_rejects_non_block_length(self) -> None:
        with self.assertRaises(CryptoError):
            ecb_decrypt(b"short", KEY)

    def test_rejects_wrong_key_length(self) -> None:
        with self.assertRaises(CryptoError):
            ecb_encrypt(b"data", b"too-short-key")


if __name__ == "__main__":
    unittest.main()
