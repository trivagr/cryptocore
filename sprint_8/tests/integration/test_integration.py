"""Тесты: integration."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"
KEY = "3f9a7c21e4b86d05a1f2c3d4e5b60718"


class CliIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:

        return subprocess.run(
            [sys.executable, str(MAIN), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def test_full_cycle_restores_file(self) -> None:
        for length in (0, 1, 15, 16, 17, 255, 1000):
            with self.subTest(length=length):
                original = self.tmp / f"original_{length}.bin"
                encrypted = self.tmp / f"encrypted_{length}.bin"
                decrypted = self.tmp / f"decrypted_{length}.bin"
                data = bytes((i * 7) % 256 for i in range(length))
                original.write_bytes(data)

                encrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                    "--key", KEY,
                    "--input", str(original), "--output", str(encrypted),
                )
                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "ecb", "--decrypt",
                    "--key", KEY,
                    "--input", str(encrypted), "--output", str(decrypted),
                )

                self.assertEqual(encrypt.returncode, 0, encrypt.stderr)
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_default_output_name(self) -> None:
        original = self.tmp / "original.txt"
        original.write_bytes(b"default output")
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", KEY, "--input", str(original),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(original.with_name(original.name + ".enc").exists())

    def test_success_is_silent(self) -> None:
        original = self.tmp / "original.txt"
        original.write_bytes(b"silent")
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", KEY, "--input", str(original),
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_missing_input_returns_1(self) -> None:
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", KEY, "--input", str(self.tmp / "missing.bin"),
            "--output", str(self.tmp / "out.bin"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("input file not found", result.stderr)

    def test_bad_arguments_return_2(self) -> None:
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--decrypt",
            "--input", str(self.tmp / "in.bin"),
            "--output", str(self.tmp / "out.bin"),
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--key", result.stderr)

    def test_crypto_error_returns_1(self) -> None:
        broken = self.tmp / "broken.bin"
        broken.write_bytes(b"12345")  # длина не кратна 16
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--decrypt",
            "--key", KEY, "--input", str(broken),
            "--output", str(self.tmp / "out.bin"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("multiple of 16", result.stderr)

    def test_full_cycle_all_modes(self) -> None:
        for mode in ("cbc", "cfb", "ofb", "ctr"):
            for length in (0, 1, 16, 17, 37):
                with self.subTest(mode=mode, length=length):
                    original = self.tmp / f"{mode}_{length}_original.bin"
                    encrypted = self.tmp / f"{mode}_{length}_encrypted.bin"
                    decrypted = self.tmp / f"{mode}_{length}_decrypted.bin"
                    data = bytes((i * 7) % 256 for i in range(length))
                    original.write_bytes(data)

                    encrypt = self.run_cli(
                        "--algorithm", "aes", "--mode", mode, "--encrypt",
                        "--key", KEY,
                        "--input", str(original), "--output", str(encrypted),
                    )
                    decrypt = self.run_cli(
                        "--algorithm", "aes", "--mode", mode, "--decrypt",
                        "--key", KEY,
                        "--input", str(encrypted), "--output", str(decrypted),
                    )
                    self.assertEqual(encrypt.returncode, 0, encrypt.stderr)
                    self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                    self.assertEqual(decrypted.read_bytes(), data)

    def test_decrypt_with_explicit_iv(self) -> None:
        original = self.tmp / "iv_original.bin"
        encrypted = self.tmp / "iv_encrypted.bin"
        ciphertext = self.tmp / "iv_ciphertext.bin"
        decrypted = self.tmp / "iv_decrypted.bin"
        data = bytes((i * 7) % 256 for i in range(37))
        original.write_bytes(data)

        encrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "cbc", "--encrypt",
            "--key", KEY,
            "--input", str(original), "--output", str(encrypted),
        )
        self.assertEqual(encrypt.returncode, 0, encrypt.stderr)

        blob = encrypted.read_bytes()
        iv_hex = blob[:16].hex()
        ciphertext.write_bytes(blob[16:])

        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", KEY, "--iv", iv_hex,
            "--input", str(ciphertext), "--output", str(decrypted),
        )
        self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
        self.assertEqual(decrypted.read_bytes(), data)

    def test_short_iv_file_returns_1(self) -> None:
        short = self.tmp / "short.bin"
        short.write_bytes(b"0123456789")
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", KEY, "--input", str(short),
            "--output", str(self.tmp / "out.bin"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("too short", result.stderr)

    def test_weak_key_warns_but_encrypts(self) -> None:
        original = self.tmp / "weak_original.txt"
        encrypted = self.tmp / "weak_encrypted.bin"
        original.write_bytes(b"weak key test")
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", "00" * 16,
            "--input", str(original), "--output", str(encrypted),
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("weak", result.stderr)
        self.assertTrue(encrypted.exists())

    def test_generated_key_encrypt_decrypt(self) -> None:
        key_pattern = re.compile(r"^\[INFO\] Generated random key: ([0-9a-f]{32})$", re.M)
        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
            with self.subTest(mode=mode):
                original = self.tmp / f"gen_{mode}_original.bin"
                encrypted = self.tmp / f"gen_{mode}_encrypted.bin"
                decrypted = self.tmp / f"gen_{mode}_decrypted.bin"
                data = bytes((i * 7) % 256 for i in range(37))
                original.write_bytes(data)

                encrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--input", str(original), "--output", str(encrypted),
                )
                self.assertEqual(encrypt.returncode, 0, encrypt.stderr)

                matches = key_pattern.findall(encrypt.stdout)
                self.assertEqual(len(matches), 1, encrypt.stdout)
                key_hex = matches[0]
                key_bytes = bytes.fromhex(key_hex)
                self.assertEqual(len(key_bytes), 16)
                self.assertNotIn(key_bytes, encrypted.read_bytes())

                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", key_hex,
                    "--input", str(encrypted), "--output", str(decrypted),
                )
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_decrypt_without_key_returns_2(self) -> None:
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "ecb", "--decrypt",
            "--input", str(self.tmp / "in.bin"),
            "--output", str(self.tmp / "out.bin"),
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--key is required for decryption", result.stderr)

if __name__ == "__main__":
    unittest.main()
