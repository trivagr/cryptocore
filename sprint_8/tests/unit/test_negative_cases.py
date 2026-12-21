"""Негативные тесты: неверные ключи/IV, сбои аутентификации и ошибки ФС."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sprint_8.src.aead import AuthenticationError, EncryptThenMAC
from sprint_8.src.file_io import FileIOError, read_file, write_file_atomic
from sprint_8.src.kdf import derive_key, pbkdf2_hmac_sha256
from sprint_8.src.models.cbc import cbc_encrypt
from sprint_8.src.models.common import CryptoError
from sprint_8.src.models.ecb import ecb_decrypt, ecb_encrypt
from sprint_8.src.models.gcm import GCM

KEY = bytes(range(16))
IV = bytes(range(16))
NONCE = bytes(range(12))


class NegativeInputTest(unittest.TestCase):
    def test_invalid_key_lengths(self) -> None:
        for length in (0, 1, 15, 17, 32):
            with self.subTest(length=length):
                bad_key = b"k" * length
                with self.assertRaises(CryptoError):
                    ecb_encrypt(b"data", bad_key)
                with self.assertRaises(CryptoError):
                    ecb_decrypt(b"\x00" * 16, bad_key)
                with self.assertRaises(CryptoError):
                    cbc_encrypt(b"data", bad_key, IV)
                with self.assertRaises(CryptoError):
                    GCM(bad_key)

    def test_invalid_iv_and_nonce(self) -> None:
        for length in (0, 1, 8, 12, 15, 17):
            with self.subTest(length=length):
                with self.assertRaises(CryptoError):
                    cbc_encrypt(b"data", KEY, b"i" * length)
        with self.assertRaises(CryptoError):
            GCM(KEY, nonce=b"")
        with self.assertRaises(CryptoError):
            EncryptThenMAC(KEY, "ctr", nonce=b"short")
        with self.assertRaises(CryptoError):
            EncryptThenMAC(b"")

    def test_invalid_kdf_parameters(self) -> None:
        with self.assertRaises(ValueError):
            pbkdf2_hmac_sha256(b"pw", b"salt", 0, 32)
        with self.assertRaises(ValueError):
            pbkdf2_hmac_sha256(b"pw", b"salt", 1, 0)
        with self.assertRaises(ValueError):
            derive_key(b"master", "ctx", -1)
        with self.assertRaises(TypeError):
            derive_key("not bytes", "ctx", 32)

    def test_invalid_types(self) -> None:
        with self.assertRaises(TypeError):
            GCM("not bytes")
        with self.assertRaises(TypeError):
            GCM(KEY).encrypt("not bytes")
        with self.assertRaises(TypeError):
            pbkdf2_hmac_sha256(123, b"salt", 1, 32)


class NegativeAuthenticationTest(unittest.TestCase):
    def test_gcm_tampering_and_wrong_aad(self) -> None:
        aad = b"correct aad"
        encrypted = GCM(KEY, NONCE).encrypt(b"secret data", aad)
        with self.assertRaises(AuthenticationError):
            GCM(KEY, NONCE).decrypt(encrypted, b"wrong aad")
        tampered_ct = bytearray(encrypted)
        tampered_ct[12] ^= 1
        with self.assertRaises(AuthenticationError):
            GCM(KEY, NONCE).decrypt(bytes(tampered_ct), aad)
        tampered_tag = bytearray(encrypted)
        tampered_tag[-1] ^= 1
        with self.assertRaises(AuthenticationError):
            GCM(KEY, NONCE).decrypt(bytes(tampered_tag), aad)
        with self.assertRaises(AuthenticationError):
            GCM(KEY).decrypt(encrypted[:20], aad)

    def test_etm_tampering_and_wrong_aad(self) -> None:
        enc = EncryptThenMAC(b"master-key", "ctr", nonce=IV)
        blob = enc.encrypt(b"secret", b"aad")
        with self.assertRaises(AuthenticationError):
            enc.decrypt(blob, b"wrong aad")
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(AuthenticationError):
            enc.decrypt(tampered, b"aad")
        with self.assertRaises(AuthenticationError):
            enc.decrypt(blob[:-32], b"aad")
        wrong_key = EncryptThenMAC(b"another-key", "ctr", nonce=IV)
        with self.assertRaises(AuthenticationError):
            wrong_key.decrypt(blob, b"aad")


class NegativeFileSystemTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_missing_input_and_unwritable_output(self) -> None:
        with self.assertRaises(FileIOError):
            read_file(self.tmp / "missing.bin")
        target = self.tmp / "file.bin"
        target.write_bytes(b"old")
        with mock.patch.object(Path, "write_bytes", side_effect=PermissionError()):
            from sprint_8.src.file_io import write_file

            with self.assertRaises(FileIOError) as ctx:
                write_file(target, b"new")
            self.assertIn("permission denied while writing", str(ctx.exception))
        with mock.patch(
            "sprint_8.src.file_io.os.replace", side_effect=PermissionError()
        ):
            with self.assertRaises(FileIOError) as ctx:
                write_file_atomic(target, b"new")
            self.assertIn("permission denied while writing", str(ctx.exception))
        self.assertEqual(target.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
