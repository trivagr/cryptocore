"""Сквозные интеграционные тесты CLI: шифры, хеши, HMAC и KDF."""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"
KEY = "00112233445566778899aabbccddeeff"


class CliEndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def run_cli(self, *args: str, stdin: bytes | None = None):
        return subprocess.run(
            [sys.executable, str(MAIN), *args],
            cwd=ROOT,
            input=stdin,
            capture_output=True,
        )

    def test_all_encryption_modes_roundtrip(self) -> None:
        data = bytes((i * 13 + 5) % 256 for i in range(257))
        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm"):
            with self.subTest(mode=mode):
                original = self.tmp / f"{mode}.bin"
                encrypted = self.tmp / f"{mode}.enc"
                decrypted = self.tmp / f"{mode}.dec"
                original.write_bytes(data)
                encrypt_args = [
                    "--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--key", KEY,
                    "--input", str(original), "--output", str(encrypted),
                ]
                decrypt_args = [
                    "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", KEY,
                    "--input", str(encrypted), "--output", str(decrypted),
                ]
                if mode == "gcm":
                    encrypt_args.extend(["--aad", "aabbccddeeff"])
                    decrypt_args.extend(["--aad", "aabbccddeeff"])
                encrypt = self.run_cli(*encrypt_args)
                decrypt = self.run_cli(*decrypt_args)
                self.assertEqual(encrypt.returncode, 0, encrypt.stderr)
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_hashes_and_hmac_end_to_end(self) -> None:
        path = self.tmp / "message.bin"
        data = b"CryptoCore end-to-end integration test"
        path.write_bytes(data)
        for algorithm, hasher in (
            ("sha256", hashlib.sha256),
            ("sha3-256", hashlib.sha3_256),
        ):
            with self.subTest(algorithm=algorithm):
                result = self.run_cli(
                    "dgst", "--algorithm", algorithm, "--input", str(path)
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = f"{hasher(data).hexdigest()}  {path}"
                self.assertEqual(result.stdout.decode().strip(), expected)

        key_bytes = bytes.fromhex("0b" * 32)
        mac = self.run_cli(
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key_bytes.hex(), "--input", str(path),
            "--output", str(self.tmp / "mac.txt"),
        )
        self.assertEqual(mac.returncode, 0, mac.stderr)
        expected_mac = stdlib_hmac.new(key_bytes, data, hashlib.sha256).hexdigest()
        self.assertEqual(
            (self.tmp / "mac.txt").read_text(encoding="utf-8").strip(),
            f"{expected_mac} {path}",
        )
        verify = self.run_cli(
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key_bytes.hex(), "--input", str(path),
            "--verify", str(self.tmp / "mac.txt"),
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn(b"[OK] HMAC verification successful", verify.stdout)

        wrong_key = self.run_cli(
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", (b"\x0c" * 32).hex(), "--input", str(path),
            "--verify", str(self.tmp / "mac.txt"),
        )
        self.assertEqual(wrong_key.returncode, 1)
        self.assertIn(b"[ERROR] HMAC verification failed", wrong_key.stderr)

    def test_gcm_wrong_aad_and_tamper_fail(self) -> None:
        original = self.tmp / "secret.bin"
        encrypted = self.tmp / "secret.enc"
        decrypted = self.tmp / "secret.dec"
        original.write_bytes(b"authenticated data")
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", KEY, "--aad", "aabb",
            "--input", str(original), "--output", str(encrypted),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        wrong_aad = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", "ccdd",
            "--input", str(encrypted), "--output", str(decrypted),
        )
        self.assertEqual(wrong_aad.returncode, 1)
        self.assertIn(b"Authentication failed", wrong_aad.stderr)
        self.assertFalse(decrypted.exists())
        blob = bytearray(encrypted.read_bytes())
        blob[-1] ^= 1
        tampered = self.tmp / "tampered.enc"
        tampered.write_bytes(bytes(blob))
        result = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", "aabb",
            "--input", str(tampered), "--output", str(decrypted),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"Authentication failed", result.stderr)
        self.assertFalse(decrypted.exists())

    def test_derive_end_to_end(self) -> None:
        salt_hex = "a1b2c3d4e5f601234567890123456789"
        result = self.run_cli(
            "derive", "--password", "MySecurePassword123!",
            "--salt", salt_hex,
            "--iterations", "10", "--length", "32",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = hashlib.pbkdf2_hmac(
            "sha256",
            b"MySecurePassword123!",
            bytes.fromhex(salt_hex),
            10,
            32,
        ).hex()
        self.assertEqual(
            result.stdout.decode().strip(), f"{expected}  {salt_hex}"
        )
        out_file = self.tmp / "derived.key"
        result = self.run_cli(
            "derive", "--password", "pw",
            "--salt", "00112233",
            "--iterations", "5", "--length", "24",
            "--output", str(out_file),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        key_hex, _ = result.stdout.decode().strip().split("  ")
        self.assertEqual(out_file.read_bytes(), bytes.fromhex(key_hex))
        self.assertEqual(len(out_file.read_bytes()), 24)

    def test_negative_cli_errors(self) -> None:
        path = self.tmp / "data.bin"
        path.write_bytes(b"data")
        cases = [
            [
                "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", "00", "--input", str(path),
            ],
            [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--input", str(self.tmp / "missing.bin"),
            ],
            [
                "dgst", "--algorithm", "sha256",
                "--input", str(self.tmp / "missing.bin"),
            ],
            ["derive", "--password", "pw", "--salt", "zz", "--iterations", "1"],
        ]
        expected_codes = [2, 1, 1, 2]
        for args, expected_code in zip(cases, expected_codes):
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, expected_code, result.stderr)


if __name__ == "__main__":
    unittest.main()
