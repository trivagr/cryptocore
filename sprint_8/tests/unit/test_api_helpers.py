"""Модульные тесты вспомогательных API, файлового ввода-вывода и валидации."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sprint_8.src.aead import AuthenticationError
from sprint_8.src.cli_parser import (
    CliError,
    parse_args,
    parse_derive_args,
    parse_dgst_args,
)
from sprint_8.src.file_io import (
    FileIOError,
    iter_file_chunks,
    read_file,
    write_file,
    write_file_atomic,
)
from sprint_8.src.hash import create_hash, format_digest_line
from sprint_8.src.hash.sha256 import SHA256
from sprint_8.src.hash.sha3_256 import SHA3_256
from sprint_8.src.kdf.pbkdf2 import pbkdf2_hmac_sha256
from sprint_8.src.mac import format_hmac_line
from sprint_8.src.models.common import (
    BLOCK_SIZE,
    AES128_KEY_SIZE,
    CryptoError,
    check_iv,
    check_key,
    pkcs7_pad,
    pkcs7_unpad,
    xor_bytes,
)
from sprint_8.src.models.gcm import GCM


class HashAndMacApiTest(unittest.TestCase):
    def test_create_hash_and_format_digest_line(self) -> None:
        sha256 = create_hash("sha256")
        self.assertIsInstance(sha256, SHA256)
        sha256.update(b"abc")
        self.assertEqual(
            sha256.hexdigest(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        sha3 = create_hash("sha3-256")
        self.assertIsInstance(sha3, SHA3_256)
        sha3.update(b"abc")
        self.assertEqual(len(sha3.hexdigest()), 64)
        with self.assertRaises(KeyError):
            create_hash("md5")
        self.assertEqual(
            format_digest_line("ABCDEF", "file.txt"), "abcdef  file.txt"
        )

    def test_format_hmac_line(self) -> None:
        self.assertEqual(format_hmac_line("AABBCC", "msg.bin"), "aabbcc msg.bin")

    def test_sha256_api_branches(self) -> None:
        hasher = SHA256()
        self.assertEqual(hasher.padding(b"abc")[:3], b"abc")
        self.assertEqual(len(hasher.padding(b"abc")) % 64, 0)
        with self.assertRaises(TypeError):
            hasher.update("not bytes")
        with self.assertRaises(ValueError):
            hasher.process_block(b"short")
        hasher.process_block(b"\x00" * 64)
        self.assertEqual(
            SHA256.hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )


class FileIoExtendedTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_iter_file_chunks(self) -> None:
        path = self.tmp / "chunks.bin"
        path.write_bytes(b"abcdefghij")
        self.assertEqual(
            list(iter_file_chunks(path, 4)), [b"abcd", b"efgh", b"ij"]
        )
        self.assertEqual(list(iter_file_chunks(path, 100)), [b"abcdefghij"])
        empty = self.tmp / "empty.bin"
        empty.write_bytes(b"")
        self.assertEqual(list(iter_file_chunks(empty)), [])

    def test_iter_file_chunks_errors(self) -> None:
        missing = self.tmp / "missing.bin"
        with self.assertRaises(FileIOError):
            list(iter_file_chunks(missing))
        with self.assertRaises(FileIOError):
            list(iter_file_chunks(self.tmp))
        path = self.tmp / "existing.bin"
        path.write_bytes(b"data")
        with mock.patch.object(Path, "open", side_effect=PermissionError()):
            with self.assertRaises(FileIOError) as ctx:
                list(iter_file_chunks(path))
            self.assertIn("permission denied", str(ctx.exception))
        with mock.patch.object(Path, "open", side_effect=OSError("read error")):
            with self.assertRaises(FileIOError) as ctx:
                list(iter_file_chunks(path))
            self.assertIn("cannot read", str(ctx.exception))
        with mock.patch.object(Path, "is_dir", return_value=False):
            with mock.patch.object(
                Path, "open", side_effect=IsADirectoryError()
            ):
                with self.assertRaises(FileIOError):
                    list(iter_file_chunks(path))
        with mock.patch.object(Path, "open", side_effect=FileNotFoundError()):
            with self.assertRaises(FileIOError):
                list(iter_file_chunks(path))

    def test_read_file_os_errors(self) -> None:
        path = self.tmp / "file.bin"
        path.write_bytes(b"data")
        cases = [
            (PermissionError(), "permission denied"),
            (IsADirectoryError(), "is a directory"),
            (OSError("boom"), "cannot read"),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(
                    Path, "read_bytes", side_effect=error
                ):
                    with self.assertRaises(FileIOError) as ctx:
                        read_file(path)
                    self.assertIn(expected, str(ctx.exception))

    def test_write_file_os_errors(self) -> None:
        path = self.tmp / "file.bin"
        cases = [
            (PermissionError(), "permission denied"),
            (IsADirectoryError(), "is a directory"),
            (FileNotFoundError(), "output directory does not exist"),
            (OSError("disk full"), "cannot write"),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(
                    Path, "write_bytes", side_effect=error
                ):
                    with self.assertRaises(FileIOError) as ctx:
                        write_file(path, b"data")
                    self.assertIn(expected, str(ctx.exception))

    def test_atomic_write_os_errors(self) -> None:
        path = self.tmp / "target.bin"
        path.write_bytes(b"old")
        mkstemp_cases = [
            (PermissionError(), "permission denied"),
            (FileNotFoundError(), "output directory does not exist"),
            (IsADirectoryError(), "is a directory"),
            (OSError("mkstemp error"), "cannot write"),
        ]
        for error, expected in mkstemp_cases:
            with self.subTest(stage="mkstemp", error=type(error).__name__):
                with mock.patch(
                    "sprint_8.src.file_io.tempfile.mkstemp",
                    side_effect=error,
                ):
                    with self.assertRaises(FileIOError) as ctx:
                        write_file_atomic(path, b"new")
                    self.assertIn(expected, str(ctx.exception))
        replace_cases = [
            (PermissionError(), "permission denied"),
            (FileNotFoundError(), "output directory does not exist"),
            (IsADirectoryError(), "is a directory"),
            (OSError("replace error"), "cannot write"),
        ]
        for error, expected in replace_cases:
            with self.subTest(stage="replace", error=type(error).__name__):
                with mock.patch(
                    "sprint_8.src.file_io.os.replace", side_effect=error
                ):
                    with self.assertRaises(FileIOError) as ctx:
                        write_file_atomic(path, b"new")
                    self.assertIn(expected, str(ctx.exception))
                self.assertEqual(path.read_bytes(), b"old")
        with mock.patch(
            "sprint_8.src.file_io.os.replace", side_effect=OSError("replace")
        ):
            with mock.patch.object(Path, "unlink", side_effect=OSError("unlink")):
                with self.assertRaises(FileIOError):
                    write_file_atomic(path, b"new")


class CommonHelpersTest(unittest.TestCase):
    def test_key_and_iv_checks(self) -> None:
        check_key(b"\x00" * AES128_KEY_SIZE)
        check_iv(b"\x00" * BLOCK_SIZE)
        with self.assertRaises(CryptoError):
            check_key(b"short")
        with self.assertRaises(CryptoError):
            check_iv(b"short")

    def test_pkcs7_unpad_errors(self) -> None:
        with self.assertRaises(CryptoError):
            pkcs7_unpad(b"")
        with self.assertRaises(CryptoError):
            pkcs7_unpad(b"x" * 15)
        with self.assertRaises(CryptoError):
            pkcs7_unpad(b"\x00" * BLOCK_SIZE)
        self.assertEqual(pkcs7_unpad(pkcs7_pad(b"data")), b"data")

    def test_xor_bytes(self) -> None:
        self.assertEqual(xor_bytes(b"\x00\xff", b"\xff\x0f"), b"\xff\xf0")
        with self.assertRaises(ValueError):
            xor_bytes(b"short", b"longer")


class Pbkdf2BranchTest(unittest.TestCase):
    def test_too_large_derived_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            pbkdf2_hmac_sha256(
                b"password", b"salt", 1, 32 * 0xFFFFFFFF + 1
            )


class GcmValidationTest(unittest.TestCase):
    KEY = bytes(range(16))
    NONCE = bytes(range(12))

    def test_constructor_validation(self) -> None:
        with self.assertRaises(TypeError):
            GCM("not bytes")
        with self.assertRaises(CryptoError):
            GCM(bytearray(b"short"))
        with self.assertRaises(CryptoError):
            GCM(b"short")
        with mock.patch("sprint_8.src.models.gcm.check_key"):
            with self.assertRaises(CryptoError):
                GCM(b"short")
        with self.assertRaises(TypeError):
            GCM(self.KEY, nonce="not bytes")
        with self.assertRaises(CryptoError):
            GCM(self.KEY, nonce=b"")

    def test_aad_chunks_validation(self) -> None:
        with self.assertRaises(TypeError):
            list(GCM._aad_chunks(123))
        with self.assertRaises(TypeError):
            list(GCM._aad_chunks([b"ok", "not bytes"]))
        self.assertEqual(
            list(GCM._aad_chunks(b"abc")), [b"abc"]
        )
        self.assertEqual(list(GCM._aad_chunks(b"")), [])
        self.assertEqual(
            list(GCM._aad_chunks([b"a", bytearray(b"b"), b"", memoryview(b"c")])),
            [b"a", b"b", b"c"],
        )

    def test_encrypt_decrypt_type_errors(self) -> None:
        cipher = GCM(self.KEY, self.NONCE)
        with self.assertRaises(TypeError):
            cipher.encrypt("not bytes")
        with self.assertRaises(TypeError):
            cipher.encrypt(b"data", 123)
        encrypted = cipher.encrypt(b"data", b"aad")
        with self.assertRaises(TypeError):
            cipher.decrypt("not bytes", b"aad")
        with self.assertRaises(TypeError):
            cipher.decrypt(encrypted, 123)

    def test_explicit_nonce_decrypt_errors(self) -> None:
        cipher = GCM(self.KEY, self.NONCE)
        with self.assertRaises(AuthenticationError):
            cipher.decrypt(b"\x00" * 12 + b"data", b"")
        with self.assertRaises(AuthenticationError):
            cipher.decrypt(self.NONCE + b"short", b"")
        with self.assertRaises(AuthenticationError):
            cipher.decrypt(b"short", b"")

    def test_mult_gf_wrapper(self) -> None:
        self.assertEqual(GCM._mult_gf(0, 123), 0)
        self.assertEqual(GCM._mult_gf(123, 0), 0)
        self.assertEqual(GCM._mult_gf(0, 0), 0)


class CliParserExtendedTest(unittest.TestCase):
    def test_dgst_parser_valid_cases(self) -> None:
        config = parse_dgst_args(
            ["--algorithm", "sha256", "--input", "file.txt"]
        )
        self.assertEqual(config.algorithm, "sha256")
        self.assertEqual(config.input_name, "file.txt")
        self.assertIsNone(config.output_path)
        self.assertFalse(config.hmac)
        self.assertFalse(config.is_stdin)
        self.assertIsNone(config.key)
        self.assertIsNone(config.verify_path)

        config = parse_dgst_args(
            [
                "--algorithm", "SHA3_256",
                "--input", "-",
                "--output", "digest.txt",
            ]
        )
        self.assertEqual(config.algorithm, "sha3-256")
        self.assertTrue(config.is_stdin)
        self.assertEqual(config.output_path, Path("digest.txt"))

        config = parse_dgst_args(
            [
                "--algorithm", "sha256",
                "--input", "msg.bin",
                "--hmac",
                "--key", "aabb",
                "--verify", "mac.txt",
            ]
        )
        self.assertTrue(config.hmac)
        self.assertEqual(config.key, b"\xaa\xbb")
        self.assertEqual(config.verify_path, Path("mac.txt"))
        self.assertIsNone(config.output_path)

    def test_dgst_parser_errors(self) -> None:
        cases = [
            ["--algorithm", "md5", "--input", "f"],
            ["--algorithm", "sha256", "--input", ""],
            ["--algorithm", "sha3-256", "--input", "f", "--hmac", "--key", "aa"],
            ["--algorithm", "sha256", "--input", "f", "--hmac"],
            ["--algorithm", "sha256", "--input", "f", "--hmac", "--key", "abc"],
            ["--algorithm", "sha256", "--input", "f", "--hmac", "--key", "zz"],
            ["--algorithm", "sha256", "--input", "f", "--key", "aa"],
            ["--algorithm", "sha256", "--input", "f", "--verify", "v.txt"],
            [
                "--algorithm", "sha256", "--input", "f", "--hmac",
                "--key", "aa", "--verify", "v.txt", "--output", "o.txt",
            ],
            [
                "--algorithm", "sha256", "--input", "f",
                "--output", "f",
            ],
            ["--algorithm", "sha256"],
            [],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(CliError):
                    parse_dgst_args(argv)

    def test_derive_parser_valid_and_error_cases(self) -> None:
        config = parse_derive_args(
            ["--password", "pw", "--salt", "aabb", "--iterations", "3", "--length", "16"]
        )
        self.assertEqual(config.algorithm, "pbkdf2")
        self.assertEqual(config.password, "pw")
        self.assertEqual(config.salt, b"\xaa\xbb")
        self.assertEqual(config.iterations, 3)
        self.assertEqual(config.length, 16)

        config = parse_derive_args(
            ["--password-file", "pw.txt", "--algorithm", "PBKDF2"]
        )
        self.assertIsNone(config.password)
        self.assertEqual(config.password_file, Path("pw.txt"))
        self.assertEqual(config.iterations, 100000)
        self.assertEqual(config.length, 32)

        config = parse_derive_args(
            ["--password-env", "PW_VAR", "--algorithm", "pbkdf2"]
        )
        self.assertEqual(config.password_env, "PW_VAR")

        error_cases = [
            ["--password", "pw", "--salt", "abc"],
            ["--password", "pw", "--salt", "zz"],
            ["--password", "pw", "--iterations", "0"],
            ["--password", "pw", "--iterations", "abc"],
            ["--password", "pw", "--length", "0"],
            ["--password", "pw", "--length", str(32 * 0xFFFFFFFF + 1)],
            ["--password", "pw", "--algorithm", "scrypt"],
            ["--password-file", ""],
            ["--password-env", ""],
            ["--password", "pw", "--password-file", "f"],
            ["--iterations", "1"],
        ]
        for argv in error_cases:
            with self.subTest(argv=argv):
                with self.assertRaises(CliError):
                    parse_derive_args(argv)

    def test_parse_key_iv_nonce_hex_with_spaces_or_letters(self) -> None:
        spaced = "00" * 15 + "  "
        key_args = [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", spaced, "--input", "plain.txt",
        ]
        with self.assertRaises(CliError):
            parse_args(key_args)
        iv_args = [
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", "3f9a7c21e4b86d05a1f2c3d4e5b60718",
            "--iv", spaced, "--input", "plain.txt",
        ]
        with self.assertRaises(CliError):
            parse_args(iv_args)
        nonce_args = [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", "3f9a7c21e4b86d05a1f2c3d4e5b60718",
            "--nonce", "zz" * 12, "--input", "plain.txt",
        ]
        with self.assertRaises(CliError):
            parse_args(nonce_args)


if __name__ == "__main__":
    unittest.main()
