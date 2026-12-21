"""Тесты: gcm security."""

from __future__ import annotations

import unittest
from unittest import mock

from sprint_8.src.aead import AuthenticationError
from sprint_8.src.models.common import CryptoError
from sprint_8.src.models.gcm import GCM


class GcmAuthenticationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes((i * 13 + 7) % 256 for i in range(16))
        self.nonce = bytes((i * 17 + 3) % 256 for i in range(12))
        self.aad = b"correct associated data"
        self.plaintext = b"secret plaintext for authentication tests"

    def test_authentication_error_is_crypto_error(self) -> None:
        self.assertTrue(issubclass(AuthenticationError, CryptoError))

    def test_wrong_aad_raises_authentication_error(self) -> None:
        encrypted = GCM(self.key, self.nonce).encrypt(
            self.plaintext, self.aad
        )
        wrong_aads = [
            b"",
            b"wrong associated data",
            self.aad[:-1],
            self.aad + b"x",
            bytes([self.aad[0] ^ 1]) + self.aad[1:],
            b"\x00" * len(self.aad),
        ]
        for wrong in wrong_aads:
            with self.subTest(aad=wrong[:12]):
                with self.assertRaises(AuthenticationError):
                    GCM(self.key, self.nonce).decrypt(encrypted, wrong)
                with self.assertRaises(AuthenticationError):
                    GCM(self.key).decrypt(encrypted, wrong)

    def test_every_bit_flip_in_ciphertext_and_tag_is_detected(self) -> None:
        plaintext = bytes(range(16))
        encrypted = GCM(self.key, self.nonce).encrypt(plaintext, self.aad)
        cipher = GCM(self.key, self.nonce)
        prefix_end = 12
        body = encrypted[prefix_end:]
        total_bits = len(body) * 8
        for bit in range(total_bits):
            byte_index = bit // 8
            flipped = bytearray(encrypted)
            flipped[prefix_end + byte_index] ^= 1 << (bit % 8)
            with self.subTest(bit=bit):
                with self.assertRaises(AuthenticationError):
                    cipher.decrypt(bytes(flipped), self.aad)

    def test_every_bit_flip_in_empty_plaintext_tag_is_detected(self) -> None:
        encrypted = GCM(self.key, self.nonce).encrypt(b"", self.aad)
        self.assertEqual(len(encrypted), 12 + 16)
        cipher = GCM(self.key, self.nonce)
        for bit in range(16 * 8):
            flipped = bytearray(encrypted)
            flipped[12 + bit // 8] ^= 1 << (bit % 8)
            with self.subTest(bit=bit):
                with self.assertRaises(AuthenticationError):
                    cipher.decrypt(bytes(flipped), self.aad)

    def test_every_bit_flip_in_nonce_is_detected(self) -> None:
        encrypted = GCM(self.key, self.nonce).encrypt(self.plaintext, self.aad)
        for bit in range(12 * 8):
            flipped = bytearray(encrypted)
            flipped[bit // 8] ^= 1 << (bit % 8)
            with self.subTest(bit=bit):
                with self.assertRaises(AuthenticationError):
                    GCM(self.key).decrypt(bytes(flipped), self.aad)

    def test_truncation_and_extension_are_detected(self) -> None:
        for length in (0, 16, 100):
            with self.subTest(length=length):
                plaintext = bytes((i * 7) % 256 for i in range(length))
                encrypted = GCM(self.key, self.nonce).encrypt(
                    plaintext, self.aad
                )
                tampered_cases = [
                    encrypted[:-1],
                    encrypted + b"\x00",
                    encrypted[12:],
                    encrypted[:11],
                    encrypted[:27],
                    encrypted[:12] + encrypted[13:],
                    encrypted[:12] + b"\x00" + encrypted[13:],
                ]
                for data in tampered_cases:
                    with self.assertRaises(AuthenticationError):
                        GCM(self.key).decrypt(data, self.aad)

    def test_wrong_key_is_detected(self) -> None:
        encrypted = GCM(self.key, self.nonce).encrypt(
            self.plaintext, self.aad
        )
        wrong_key = bytes([self.key[0] ^ 1]) + self.key[1:]
        with self.assertRaises(AuthenticationError):
            GCM(wrong_key).decrypt(encrypted, self.aad)

    def test_tag_is_verified_before_decryption(self) -> None:
        encrypted = GCM(self.key, self.nonce).encrypt(
            self.plaintext, self.aad
        )
        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        cipher = GCM(self.key, self.nonce)
        with mock.patch.object(
            cipher, "_gctr", wraps=cipher._gctr
        ) as decrypt_step:
            with self.assertRaises(AuthenticationError):
                cipher.decrypt(tampered, self.aad)
            decrypt_step.assert_not_called()

    def test_invalid_aad_types_raise_type_error(self) -> None:
        for bad_aad in (123, "string aad", [b"ok", "not bytes"], [1, 2, 3]):
            with self.subTest(aad=bad_aad):
                with self.assertRaises(TypeError):
                    GCM(self.key, self.nonce).encrypt(b"data", bad_aad)
        encrypted = GCM(self.key, self.nonce).encrypt(b"data", b"aad")
        for bad_aad in (123, "string aad", [b"ok", "not bytes"]):
            with self.subTest(aad=bad_aad):
                with self.assertRaises(TypeError):
                    GCM(self.key, self.nonce).decrypt(encrypted, bad_aad)

    def test_chunked_aad_matches_single_bytes(self) -> None:
        aad = bytes((i * 11 + 5) % 256 for i in range(257))
        plaintext = b"chunk boundary test"
        expected = GCM(self.key, self.nonce).encrypt(plaintext, aad)
        split_points = [
            [1, 1, 1, 1],
            [15, 1, 16, 17],
            [16, 16, 16],
            [5, 0, 11, 0, 13, 100],
            [31, 32, 33, 64, 97],
        ]
        for cuts in split_points:
            chunks = []
            position = 0
            for size in cuts:
                chunks.append(aad[position:position + size])
                position += size
            chunks.append(aad[position:])
            with self.subTest(cuts=cuts):
                actual = GCM(self.key, self.nonce).encrypt(
                    plaintext, iter(chunks)
                )
                self.assertEqual(actual, expected)
                self.assertEqual(
                    GCM(self.key, self.nonce).decrypt(
                        actual, iter(chunks)
                    ),
                    plaintext,
                )

    def test_generator_aad_is_consumed_once(self) -> None:
        aad = b"generator aad data"
        plaintext = b"generator test"
        aad_generator = iter([aad[:10], aad[10:]])
        encrypted = GCM(self.key, self.nonce).encrypt(
            plaintext, aad_generator
        )
        with self.assertRaises(AuthenticationError):
            GCM(self.key, self.nonce).decrypt(encrypted, aad_generator)
        self.assertEqual(
            GCM(self.key, self.nonce).decrypt(
                encrypted, iter([aad[:5], aad[5:]])
            ),
            plaintext,
        )


if __name__ == "__main__":
    unittest.main()
