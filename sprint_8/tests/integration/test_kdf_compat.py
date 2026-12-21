"""Тесты: kdf compat."""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from sprint_8.src.kdf.pbkdf2 import pbkdf2_hmac_sha256


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for base in (
        Path(r"C:\Program Files\Git\usr\bin"),
        Path(r"C:\Program Files\Git\mingw64\bin"),
    ):
        candidate = base / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    return None


OPENSSL = _find_tool("openssl")
ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class OpenSslKdfCompatTest(unittest.TestCase):
    def run_openssl_kdf(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [OPENSSL, "kdf", *args],
            capture_output=True,
            text=True,
        )

    def parse_openssl_hex(self, output: str) -> str:
        return output.strip().replace(":", "").replace("\n", "").lower()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(MAIN), "derive", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def test_library_matches_openssl_command_from_spec(self) -> None:
        result = self.run_openssl_kdf(
            "-keylen", "32",
            "-kdfopt", "digest:SHA256",
            "-kdfopt", "pass:test",
            "-kdfopt", "salt:1234567890abcdef",
            "-kdfopt", "iter:1000",
            "PBKDF2",
        )
        if result.returncode != 0:
            self.skipTest(
                f"openssl kdf PBKDF2 is not supported: {result.stderr.strip()}"
            )
        expected = self.parse_openssl_hex(result.stdout)
        actual = pbkdf2_hmac_sha256(
            b"test", b"1234567890abcdef", 1000, 32
        ).hex()
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), 64)

    def test_library_matches_openssl_hex_password_and_salt(self) -> None:
        for password_hex, salt_hex in (
            ("74657374", "1234567890abcdef"),
            ("00ff70617373", "00ff102030405060708090a0b0c0d0e0f0"),
            ("00", "00ff"),
        ):
            with self.subTest(password_hex=password_hex, salt_hex=salt_hex):
                result = self.run_openssl_kdf(
                    "-keylen", "48",
                    "-kdfopt", "digest:SHA256",
                    "-kdfopt", f"hexpass:{password_hex}",
                    "-kdfopt", f"hexsalt:{salt_hex}",
                    "-kdfopt", "iter:5",
                    "PBKDF2",
                )
                if result.returncode != 0:
                    self.skipTest(
                        "openssl kdf hexpass/hexsalt is not supported: "
                        f"{result.stderr.strip()}"
                    )
                expected = self.parse_openssl_hex(result.stdout)
                actual = pbkdf2_hmac_sha256(
                    bytes.fromhex(password_hex),
                    bytes.fromhex(salt_hex),
                    5,
                    48,
                ).hex()
                self.assertEqual(actual, expected)

    def test_library_matches_openssl_various_lengths_and_iterations(self) -> None:
        for length, iterations in ((1, 1), (16, 10), (20, 100), (64, 50), (100, 7)):
            with self.subTest(length=length, iterations=iterations):
                result = self.run_openssl_kdf(
                    "-keylen", str(length),
                    "-kdfopt", "digest:SHA256",
                    "-kdfopt", "hexpass:70617373776f7264",
                    "-kdfopt", "hexsalt:73616c74",
                    "-kdfopt", f"iter:{iterations}",
                    "PBKDF2",
                )
                if result.returncode != 0:
                    self.skipTest(
                        f"openssl kdf PBKDF2 failed: {result.stderr.strip()}"
                    )
                expected = self.parse_openssl_hex(result.stdout)
                actual = pbkdf2_hmac_sha256(
                    b"password", b"salt", iterations, length
                ).hex()
                self.assertEqual(actual, expected)

    def test_cli_matches_openssl(self) -> None:
        salt_ascii = b"1234567890abcdef"
        cli = self.run_cli(
            "--password", "test",
            "--salt", salt_ascii.hex(),
            "--iterations", "100",
            "--length", "32",
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        cli_key, cli_salt = cli.stdout.strip().split("  ")
        self.assertEqual(cli_salt, salt_ascii.hex())

        openssl_ascii = self.run_openssl_kdf(
            "-keylen", "32",
            "-kdfopt", "digest:SHA256",
            "-kdfopt", "pass:test",
            "-kdfopt", "salt:1234567890abcdef",
            "-kdfopt", "iter:100",
            "PBKDF2",
        )
        if openssl_ascii.returncode != 0:
            self.skipTest(
                f"openssl kdf PBKDF2 failed: {openssl_ascii.stderr.strip()}"
            )
        self.assertEqual(cli_key, self.parse_openssl_hex(openssl_ascii.stdout))

        cli_hex_salt = self.run_cli(
            "--password", "test",
            "--salt", "1234567890abcdef",
            "--iterations", "100",
            "--length", "32",
        )
        self.assertEqual(cli_hex_salt.returncode, 0, cli_hex_salt.stderr)
        cli_hex_key, cli_hex_salt_out = cli_hex_salt.stdout.strip().split("  ")
        self.assertEqual(cli_hex_salt_out, "1234567890abcdef")
        openssl_hex = self.run_openssl_kdf(
            "-keylen", "32",
            "-kdfopt", "digest:SHA256",
            "-kdfopt", "hexpass:74657374",
            "-kdfopt", "hexsalt:1234567890abcdef",
            "-kdfopt", "iter:100",
            "PBKDF2",
        )
        if openssl_hex.returncode != 0:
            self.skipTest(
                f"openssl kdf hexsalt failed: {openssl_hex.stderr.strip()}"
            )
        self.assertEqual(
            cli_hex_key, self.parse_openssl_hex(openssl_hex.stdout)
        )


if __name__ == "__main__":
    unittest.main()
