"""Тесты: derive cli."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sprint_8.src.cli_parser import (
    CliError,
    DeriveConfig,
    parse_derive_args,
)

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"
PASSWORD = "MySecurePassword123!"
SALT_HEX = "a1b2c3d4e5f601234567890123456789"


class DeriveParserTest(unittest.TestCase):
    def test_defaults(self) -> None:
        config = parse_derive_args(["--password", "pw"])
        self.assertIsInstance(config, DeriveConfig)
        self.assertEqual(config.algorithm, "pbkdf2")
        self.assertEqual(config.password, "pw")
        self.assertIsNone(config.salt)
        self.assertEqual(config.iterations, 100000)
        self.assertEqual(config.length, 32)
        self.assertIsNone(config.output_path)

    def test_explicit_options(self) -> None:
        config = parse_derive_args(
            [
                "--password", PASSWORD,
                "--salt", SALT_HEX.upper(),
                "--iterations", "1234",
                "--length", "48",
                "--algorithm", "PBKDF2",
                "--output", "key.bin",
            ]
        )
        self.assertEqual(config.algorithm, "pbkdf2")
        self.assertEqual(config.password, PASSWORD)
        self.assertEqual(config.salt, bytes.fromhex(SALT_HEX))
        self.assertEqual(config.iterations, 1234)
        self.assertEqual(config.length, 48)
        self.assertEqual(config.output_path, Path("key.bin"))

    def test_empty_password_and_salt(self) -> None:
        config = parse_derive_args(
            ["--password", "", "--salt", "", "--iterations", "1", "--length", "1"]
        )
        self.assertEqual(config.password, "")
        self.assertEqual(config.salt, b"")
        self.assertEqual(config.iterations, 1)
        self.assertEqual(config.length, 1)

    def test_missing_password_rejected(self) -> None:
        with self.assertRaises(CliError):
            parse_derive_args(["--iterations", "1"])

    def test_invalid_salt_rejected(self) -> None:
        for bad in ("abc", "zz", "aa bb", "0g"):
            with self.subTest(salt=bad):
                with self.assertRaises(CliError):
                    parse_derive_args(["--password", "pw", "--salt", bad])

    def test_invalid_iterations_rejected(self) -> None:
        for bad in ("0", "-1", "abc", "1.5", ""):
            with self.subTest(iterations=bad):
                with self.assertRaises(CliError):
                    parse_derive_args(["--password", "pw", "--iterations", bad])

    def test_invalid_length_rejected(self) -> None:
        for bad in ("0", "-5", "abc", "2.5", ""):
            with self.subTest(length=bad):
                with self.assertRaises(CliError):
                    parse_derive_args(["--password", "pw", "--length", bad])

    def test_unsupported_algorithm_rejected(self) -> None:
        for algorithm in ("argon2", "scrypt", "hkdf"):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(CliError):
                    parse_derive_args(
                        ["--password", "pw", "--algorithm", algorithm]
                    )


class DeriveCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(MAIN), "derive", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def expected_key(
        self, password: str, salt: bytes, iterations: int, length: int
    ) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations, length
        ).hex()

    def test_output_format_and_known_result(self) -> None:
        result = self.run_cli(
            "--password", PASSWORD,
            "--salt", SALT_HEX,
            "--iterations", "10",
            "--length", "32",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1)
        key_hex, salt_hex = lines[0].split("  ")
        self.assertEqual(salt_hex, SALT_HEX)
        self.assertEqual(
            key_hex,
            self.expected_key(
                PASSWORD, bytes.fromhex(SALT_HEX), 10, 32
            ),
        )
        self.assertEqual(len(key_hex), 64)
        self.assertEqual(lines[0], f"{key_hex}  {SALT_HEX}")

    def test_default_algorithm_and_supported_algorithm(self) -> None:
        for extra in ((), ("--algorithm", "pbkdf2"), ("--algorithm", "PBKDF2")):
            with self.subTest(extra=extra):
                result = self.run_cli(
                    "--password", PASSWORD,
                    "--salt", "0011223344556677",
                    "--iterations", "2",
                    "--length", "16",
                    *extra,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = self.expected_key(
                    PASSWORD, bytes.fromhex("0011223344556677"), 2, 16
                )
                self.assertEqual(
                    result.stdout.strip(),
                    f"{expected}  0011223344556677",
                )

    def test_random_salt_is_16_bytes_unique_and_used_for_key(self) -> None:
        results = []
        for _ in range(3):
            result = self.run_cli(
                "--password", "AnotherPassword",
                "--iterations", "1",
                "--length", "16",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            key_hex, salt_hex = result.stdout.strip().split("  ")
            self.assertEqual(len(salt_hex), 32)
            self.assertEqual(len(key_hex), 32)
            salt = bytes.fromhex(salt_hex)
            self.assertEqual(
                key_hex,
                self.expected_key("AnotherPassword", salt, 1, 16),
            )
            results.append((key_hex, salt_hex))
        salts = {salt for _, salt in results}
        keys = {key for key, _ in results}
        self.assertEqual(len(salts), 3)
        self.assertEqual(len(keys), 3)
        for salt_hex in salts:
            int(salt_hex, 16)

    def test_output_flag_writes_raw_key_bytes_only(self) -> None:
        out = self.tmp / "app.key"
        result = self.run_cli(
            "--password", "app_key",
            "--salt", SALT_HEX,
            "--iterations", "10",
            "--length", "32",
            "--output", str(out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        key_hex, salt_hex = result.stdout.strip().split("  ")
        self.assertEqual(salt_hex, SALT_HEX)
        raw = out.read_bytes()
        self.assertEqual(raw, bytes.fromhex(key_hex))
        self.assertEqual(len(raw), 32)
        self.assertNotIn(bytes.fromhex(SALT_HEX), raw)
        self.assertEqual(
            raw,
            hashlib.pbkdf2_hmac(
                "sha256", b"app_key", bytes.fromhex(SALT_HEX), 10, 32
            ),
        )

    def test_lengths_one_to_hundred(self) -> None:
        for length in (1, 2, 15, 16, 20, 31, 32, 33, 64, 100):
            with self.subTest(length=length):
                result = self.run_cli(
                    "--password", "length-test",
                    "--salt", "00112233",
                    "--iterations", "1",
                    "--length", str(length),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                key_hex, _ = result.stdout.strip().split("  ")
                self.assertEqual(len(key_hex), length * 2)
                self.assertEqual(
                    key_hex,
                    self.expected_key(
                        "length-test", bytes.fromhex("00112233"), 1, length
                    ),
                )

    def test_unicode_and_special_characters_password(self) -> None:
        for password in ("пароль-с-юникодом", "p@ss w0rd!&$#", ""):
            with self.subTest(password=password):
                result = self.run_cli(
                    "--password", password,
                    "--salt", "aabbccddeeff",
                    "--iterations", "2",
                    "--length", "24",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                key_hex, _ = result.stdout.strip().split("  ")
                self.assertEqual(
                    key_hex,
                    self.expected_key(
                        password, bytes.fromhex("aabbccddeeff"), 2, 24
                    ),
                )

    def test_bad_arguments_return_2(self) -> None:
        cases = {
            "missing_password": ["--iterations", "1"],
            "odd_salt": ["--password", "pw", "--salt", "abc", "--iterations", "1"],
            "non_hex_salt": ["--password", "pw", "--salt", "zz", "--iterations", "1"],
            "zero_iterations": ["--password", "pw", "--iterations", "0"],
            "negative_iterations": ["--password", "pw", "--iterations", "-1"],
            "zero_length": ["--password", "pw", "--length", "0"],
            "negative_length": ["--password", "pw", "--length", "-2"],
            "unsupported_algorithm": ["--password", "pw", "--algorithm", "scrypt"],
        }
        for label, args in cases.items():
            with self.subTest(case=label):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("cryptocore: error:", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_missing_output_directory_returns_1_without_stdout(self) -> None:
        out = self.tmp / "missing_dir" / "key.bin"
        result = self.run_cli(
            "--password", "pw",
            "--salt", "00" * 16,
            "--iterations", "1",
            "--length", "16",
            "--output", str(out),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("output directory does not exist", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(out.exists())

    def test_help_lists_options(self) -> None:
        result = self.run_cli("--help")
        self.assertEqual(result.returncode, 0)
        for option in (
            "--password", "--salt", "--iterations",
            "--length", "--algorithm", "--output",
        ):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main()
