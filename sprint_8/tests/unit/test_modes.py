"""Тесты: modes."""

from __future__ import annotations

import unittest

from sprint_8.src.models.cbc import cbc_decrypt, cbc_encrypt
from sprint_8.src.models.cfb import cfb_decrypt, cfb_encrypt
from sprint_8.src.models.common import BLOCK_SIZE, CryptoError
from sprint_8.src.models.ctr import ctr_decrypt, ctr_encrypt
from sprint_8.src.models.ofb import ofb_decrypt, ofb_encrypt

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
IV = bytes.fromhex("aabbccddeeff00112233445566778899")

MODES = {
    "cbc": (cbc_encrypt, cbc_decrypt),
    "cfb": (cfb_encrypt, cfb_decrypt),
    "ofb": (ofb_encrypt, ofb_decrypt),
    "ctr": (ctr_encrypt, ctr_decrypt),
}
STREAM_MODES = ("cfb", "ofb", "ctr")


class ModesRoundTripTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        for name, (encrypt, decrypt) in MODES.items():
            for length in (0, 1, 15, 16, 17, 255, 1000):
                with self.subTest(mode=name, length=length):
                    data = bytes((i * 7) % 256 for i in range(length))
                    self.assertEqual(
                        decrypt(encrypt(data, KEY, IV), KEY, IV), data
                    )

    def test_cbc_ciphertext_is_multiple_of_block(self) -> None:
        for length in (0, 1, 15, 16, 17, 255):
            with self.subTest(length=length):
                ciphertext = cbc_encrypt(bytes(length), KEY, IV)
                self.assertEqual(len(ciphertext) % BLOCK_SIZE, 0)
                self.assertGreaterEqual(len(ciphertext), BLOCK_SIZE)

    def test_stream_modes_do_not_pad(self) -> None:
        for name in STREAM_MODES:
            encrypt = MODES[name][0]
            for length in (0, 1, 15, 16, 17, 37, 255):
                with self.subTest(mode=name, length=length):
                    data = bytes((i * 3) % 256 for i in range(length))
                    self.assertEqual(len(encrypt(data, KEY, IV)), length)

    def test_different_iv_changes_ciphertext(self) -> None:
        data = bytes(range(32))
        other_iv = bytes(range(16))
        for name, (encrypt, _) in MODES.items():
            with self.subTest(mode=name):
                self.assertNotEqual(
                    encrypt(data, KEY, IV), encrypt(data, KEY, other_iv)
                )

    def test_invalid_iv_rejected(self) -> None:
        for name, (encrypt, decrypt) in MODES.items():
            with self.subTest(mode=name):
                with self.assertRaises(CryptoError):
                    encrypt(b"data", KEY, b"short")
                with self.assertRaises(CryptoError):
                    decrypt(b"data", KEY, b"short")

    def test_invalid_key_rejected(self) -> None:
        for name, (encrypt, _) in MODES.items():
            with self.subTest(mode=name):
                with self.assertRaises(CryptoError):
                    encrypt(b"data", b"short-key", IV)

    def test_cbc_decrypt_rejects_bad_length(self) -> None:
        with self.assertRaises(CryptoError):
            cbc_decrypt(b"12345", KEY, IV)


if __name__ == "__main__":
    unittest.main()
