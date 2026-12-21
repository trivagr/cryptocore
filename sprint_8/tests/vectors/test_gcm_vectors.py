"""Тесты: gcm vectors."""

from __future__ import annotations

import unittest

from sprint_8.src.aead import AuthenticationError
from sprint_8.src.models.gcm import GCM

NIST_VECTORS = [
    {
        "name": "case1_empty",
        "key": "00" * 16,
        "nonce": "00" * 12,
        "plaintext": "",
        "aad": "",
        "expected": "58e2fccefa7e3061367f1d57a4e7455a",
    },
    {
        "name": "case2_one_block",
        "key": "00" * 16,
        "nonce": "00" * 12,
        "plaintext": "00" * 16,
        "aad": "",
        "expected": (
            "0388dace60b6a392f328c2b971b2fe78"
            "ab6e47d42cec13bdf53a67b21257bddf"
        ),
    },
    {
        "name": "case3_64_bytes",
        "key": "feffe9928665731c6d6a8f9467308308",
        "nonce": "cafebabefacedbaddecaf888",
        "plaintext": (
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b391aafd255"
        ),
        "aad": "",
        "expected": (
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091473f5985"
            "4d5c2af327cd64a62cf35abd2ba6fab4"
        ),
    },
    {
        "name": "case4_60_bytes_with_aad",
        "key": "feffe9928665731c6d6a8f9467308308",
        "nonce": "cafebabefacedbaddecaf888",
        "plaintext": (
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        ),
        "aad": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "expected": (
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091"
            "5bc94fbc3221a5db94fae95ae7121a47"
        ),
    },
    {
        "name": "case5_64_bit_nonce",
        "key": "feffe9928665731c6d6a8f9467308308",
        "nonce": "cafebabefacedbad",
        "plaintext": (
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        ),
        "aad": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "expected": (
            "61353b4c2806934a777ff51fa22a4755"
            "699b2a714fcdc6f83766e5f97b6c7423"
            "73806900e49f24b22b097544d4896b42"
            "4989b5e1ebac0f07c23f4598"
            "3612d2e79e3b0785561be14aaca2fccb"
        ),
    },
]


class GcmNistVectorsTest(unittest.TestCase):
    def test_nist_sp800_38d_known_answers(self) -> None:
        for vector in NIST_VECTORS:
            with self.subTest(vector=vector["name"]):
                key = bytes.fromhex(vector["key"])
                nonce = bytes.fromhex(vector["nonce"])
                plaintext = bytes.fromhex(vector["plaintext"])
                aad = bytes.fromhex(vector["aad"])
                expected = bytes.fromhex(vector["expected"])

                encrypted = GCM(key, nonce).encrypt(plaintext, aad)
                self.assertEqual(encrypted[:len(nonce)], nonce)
                self.assertEqual(encrypted[len(nonce):], expected)
                self.assertEqual(
                    GCM(key, nonce).decrypt(encrypted, aad), plaintext
                )

    def test_nist_vectors_with_default_decrypt_nonce_extraction(self) -> None:
        for vector in NIST_VECTORS:
            if len(bytes.fromhex(vector["nonce"])) != 12:
                continue
            with self.subTest(vector=vector["name"]):
                key = bytes.fromhex(vector["key"])
                nonce = bytes.fromhex(vector["nonce"])
                plaintext = bytes.fromhex(vector["plaintext"])
                aad = bytes.fromhex(vector["aad"])
                expected = bytes.fromhex(vector["expected"])
                encrypted = nonce + expected
                self.assertEqual(GCM(key).decrypt(encrypted, aad), plaintext)

    def test_nist_decrypt_rejects_wrong_aad(self) -> None:
        vector = NIST_VECTORS[3]
        key = bytes.fromhex(vector["key"])
        nonce = bytes.fromhex(vector["nonce"])
        plaintext = bytes.fromhex(vector["plaintext"])
        aad = bytes.fromhex(vector["aad"])
        encrypted = GCM(key, nonce).encrypt(plaintext, aad)
        with self.assertRaises(AuthenticationError):
            GCM(key, nonce).decrypt(encrypted, bytes.fromhex("00"))
        with self.assertRaises(AuthenticationError):
            GCM(key, nonce).decrypt(encrypted, b"")


class GcmRoundTripTest(unittest.TestCase):
    def test_roundtrip_various_lengths_and_nonces(self) -> None:
        key = bytes((i * 13 + 7) % 256 for i in range(16))
        for nonce_len in (12, 8, 16, 60):
            nonce = bytes((i * 17 + 3) % 256 for i in range(nonce_len))
            enc_cipher = GCM(key, nonce)
            dec_cipher = GCM(key, nonce)
            auto_cipher = GCM(key) if nonce_len == 12 else None
            for pt_len in (0, 1, 15, 16, 17, 31, 32, 33, 100, 255):
                for aad_len in (0, 1, 15, 16, 17, 33):
                    with self.subTest(
                        nonce_len=nonce_len, pt_len=pt_len, aad_len=aad_len
                    ):
                        pt = bytes((i * 29 + 5) % 256 for i in range(pt_len))
                        aad = bytes((i * 31 + 1) % 256 for i in range(aad_len))
                        enc = enc_cipher.encrypt(pt, aad)
                        self.assertEqual(len(enc), nonce_len + pt_len + 16)
                        self.assertEqual(enc[:nonce_len], nonce)
                        self.assertEqual(dec_cipher.decrypt(enc, aad), pt)
                        if auto_cipher is not None:
                            self.assertEqual(auto_cipher.decrypt(enc, aad), pt)

    def test_empty_aad_default_and_explicit_are_identical(self) -> None:
        key = bytes(range(16))
        nonce = bytes(range(12))
        pt = b"empty aad test"
        default = GCM(key, nonce).encrypt(pt)
        explicit = GCM(key, nonce).encrypt(pt, b"")
        self.assertEqual(default, explicit)
        self.assertEqual(GCM(key, nonce).decrypt(default), pt)
        self.assertEqual(GCM(key, nonce).decrypt(default, b""), pt)

    def test_empty_plaintext_with_and_without_aad(self) -> None:
        key = bytes(range(16))
        nonce = bytes(range(12))
        for aad in (b"", b"header", bytes(range(256))):
            with self.subTest(aad_len=len(aad)):
                encrypted = GCM(key, nonce).encrypt(b"", aad)
                self.assertEqual(len(encrypted), 12 + 16)
                self.assertEqual(GCM(key, nonce).decrypt(encrypted, aad), b"")

    def test_accepts_bytearray_and_memoryview_aad(self) -> None:
        key = bytes(range(16))
        nonce = bytes(range(12))
        pt = b"buffer aad"
        expected = GCM(key, nonce).encrypt(pt, b"aad bytes")
        self.assertEqual(
            GCM(key, nonce).encrypt(pt, bytearray(b"aad bytes")), expected
        )
        self.assertEqual(
            GCM(key, nonce).encrypt(pt, memoryview(b"aad bytes")), expected
        )
        self.assertEqual(
            GCM(key, nonce).decrypt(expected, bytearray(b"aad bytes")), pt
        )

    def test_default_nonce_random_and_unique(self) -> None:
        key = bytes(range(16))
        nonces = set()
        for _ in range(1000):
            nonce = GCM(key).nonce
            self.assertEqual(len(nonce), 12)
            nonces.add(nonce)
        self.assertEqual(len(nonces), 1000)

    def test_each_encrypt_call_uses_fresh_nonce(self) -> None:
        key = bytes(range(16))
        cipher = GCM(key)
        pt = b"same plaintext"
        outputs = [cipher.encrypt(pt) for _ in range(1000)]
        nonces = {out[:12] for out in outputs}
        self.assertEqual(len(nonces), 1000)
        self.assertEqual(len(set(outputs)), 1000)
        self.assertEqual(cipher.nonce, outputs[-1][:12])

    def test_explicit_nonce_encrypt_is_deterministic(self) -> None:
        key = bytes(range(16))
        nonce = bytes(range(12))
        pt = b"deterministic"
        first = GCM(key, nonce).encrypt(pt, b"aad")
        second = GCM(key, nonce).encrypt(pt, b"aad")
        self.assertEqual(first, second)
        self.assertEqual(first[:12], nonce)


if __name__ == "__main__":
    unittest.main()
