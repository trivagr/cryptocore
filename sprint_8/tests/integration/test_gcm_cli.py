"""Тесты: gcm cli."""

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
AAD = "aabbccddeeff"


class GcmCliTest(unittest.TestCase):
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

    def encrypt(
        self,
        data: bytes,
        name: str = "plain.bin",
        aad: str | None = None,
        *extra: str,
    ) -> tuple[Path, Path, subprocess.CompletedProcess[str]]:
        plain = self.tmp / name
        plain.write_bytes(data)
        out = self.tmp / (name + ".enc")
        args = [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", KEY, "--input", str(plain), "--output", str(out),
            *extra,
        ]
        if aad is not None:
            args.extend(["--aad", aad])
        result = self.run_cli(*args)
        return plain, out, result

    def test_encrypt_output_format_and_roundtrip(self) -> None:
        for length in (0, 1, 15, 16, 17, 100):
            with self.subTest(length=length):
                data = bytes((i * 7 + 3) % 256 for i in range(length))
                plain, encrypted, result = self.encrypt(
                    data, f"plain_{length}.bin", AAD
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                blob = encrypted.read_bytes()
                self.assertEqual(len(blob), 12 + length + 16)

                decrypted = self.tmp / f"decrypted_{length}.bin"
                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                    "--key", KEY, "--aad", AAD,
                    "--input", str(encrypted), "--output", str(decrypted),
                )
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_encrypt_uses_fresh_random_nonce(self) -> None:
        first_plain, first_out, first = self.encrypt(b"same plaintext", "one.bin")
        second_plain, second_out, second = self.encrypt(b"same plaintext", "two.bin")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        first_blob = first_out.read_bytes()
        second_blob = second_out.read_bytes()
        self.assertNotEqual(first_blob[:12], second_blob[:12])
        self.assertNotEqual(first_blob, second_blob)

    def test_gcm_default_aad_is_empty(self) -> None:
        data = b"no associated data"
        plain, encrypted, result = self.encrypt(data, "noaad.bin")
        self.assertEqual(result.returncode, 0, result.stderr)
        decrypted = self.tmp / "noaad.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY,
            "--input", str(encrypted), "--output", str(decrypted),
        )
        self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
        self.assertEqual(decrypted.read_bytes(), data)

        decrypt_empty = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", "",
            "--input", str(encrypted), "--output", str(self.tmp / "noaad2.dec"),
        )
        self.assertEqual(decrypt_empty.returncode, 0, decrypt_empty.stderr)

    def test_decrypt_with_explicit_nonce_via_iv_and_nonce_alias(self) -> None:
        data = b"explicit nonce round-trip"
        plain, encrypted, result = self.encrypt(data, "explicit.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        blob = encrypted.read_bytes()
        nonce_hex = blob[:12].hex()
        body = self.tmp / "explicit.body"
        body.write_bytes(blob[12:])

        for option in ("--iv", "--nonce"):
            with self.subTest(option=option):
                decrypted = self.tmp / f"explicit_{option[2:]}.dec"
                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                    "--key", KEY, option, nonce_hex, "--aad", AAD,
                    "--input", str(body), "--output", str(decrypted),
                )
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_wrong_aad_fails_without_output_file(self) -> None:
        plain, encrypted, result = self.encrypt(b"top secret", "wrongaad.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        decrypted = self.tmp / "wrongaad.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", "001122334455",
            "--input", str(encrypted), "--output", str(decrypted),
        )
        self.assertEqual(decrypt.returncode, 1)
        self.assertIn("Authentication failed", decrypt.stderr)
        self.assertEqual(decrypt.stdout, "")
        self.assertFalse(decrypted.exists())
        self.assertEqual(
            sorted(p.name for p in self.tmp.iterdir()),
            ["wrongaad.bin", "wrongaad.bin.enc"],
        )

    def test_decrypt_explicit_nonce_accepts_full_container(self) -> None:
        data = b"full container with explicit nonce"
        plain, encrypted, result = self.encrypt(data, "full.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        nonce_hex = encrypted.read_bytes()[:12].hex()
        for option in ("--iv", "--nonce"):
            with self.subTest(option=option):
                decrypted = self.tmp / f"full_{option[2:]}.dec"
                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                    "--key", KEY, option, nonce_hex, "--aad", AAD,
                    "--input", str(encrypted), "--output", str(decrypted),
                )
                self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_decrypt_with_wrong_explicit_nonce_fails_without_output(self) -> None:
        plain, encrypted, result = self.encrypt(b"nonce check", "nonce.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        wrong_nonce = "00" * 12
        out = self.tmp / "nonce.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--nonce", wrong_nonce, "--aad", AAD,
            "--input", str(encrypted), "--output", str(out),
        )
        self.assertEqual(decrypt.returncode, 1)
        self.assertIn("Authentication failed", decrypt.stderr)
        self.assertFalse(out.exists())

    def test_binary_aad_with_zero_and_ff_bytes(self) -> None:
        data = b"binary associated data"
        aad = "00ff10a5007f80ff" * 3
        plain, encrypted, result = self.encrypt(data, "binary_aad.bin", aad.upper())
        self.assertEqual(result.returncode, 0, result.stderr)
        decrypted = self.tmp / "binary_aad.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", aad,
            "--input", str(encrypted), "--output", str(decrypted),
        )
        self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
        self.assertEqual(decrypted.read_bytes(), data)

        bad = self.tmp / "binary_aad_bad.dec"
        fail = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", aad[:-2] + "fe",
            "--input", str(encrypted), "--output", str(bad),
        )
        self.assertEqual(fail.returncode, 1)
        self.assertIn("Authentication failed", fail.stderr)
        self.assertFalse(bad.exists())

    def test_missing_output_directory_returns_1_without_creating_file(self) -> None:
        plain, encrypted, result = self.encrypt(b"dir check", "dircheck.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.tmp / "missing_dir" / "out.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", AAD,
            "--input", str(encrypted), "--output", str(out),
        )
        self.assertEqual(decrypt.returncode, 1)
        self.assertIn("output directory does not exist", decrypt.stderr)
        self.assertFalse(out.exists())

    def test_tampered_ciphertext_and_tag_fail_without_output_file(self) -> None:
        plain, encrypted, result = self.encrypt(b"tamper me please", "tamper.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        blob = bytearray(encrypted.read_bytes())

        tampered_paths = []
        ct_tampered = bytearray(blob)
        ct_tampered[14] ^= 0x01
        ct_path = self.tmp / "tamper_ct.bin"
        ct_path.write_bytes(bytes(ct_tampered))
        tampered_paths.append(ct_path)

        tag_tampered = bytearray(blob)
        tag_tampered[-1] ^= 0x80
        tag_path = self.tmp / "tamper_tag.bin"
        tag_path.write_bytes(bytes(tag_tampered))
        tampered_paths.append(tag_path)

        for index, path in enumerate(tampered_paths):
            with self.subTest(path=path.name):
                out = self.tmp / f"tamper_{index}.dec"
                decrypt = self.run_cli(
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                    "--key", KEY, "--aad", AAD,
                    "--input", str(path), "--output", str(out),
                )
                self.assertEqual(decrypt.returncode, 1)
                self.assertIn("Authentication failed", decrypt.stderr)
                self.assertEqual(decrypt.stdout, "")
                self.assertFalse(out.exists())

    def test_auth_failure_does_not_overwrite_existing_output(self) -> None:
        plain, encrypted, result = self.encrypt(b"preserve old output", "keep.bin", AAD)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.tmp / "keep.dec"
        out.write_bytes(b"existing content")
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--aad", "ffff",
            "--input", str(encrypted), "--output", str(out),
        )
        self.assertEqual(decrypt.returncode, 1)
        self.assertIn("Authentication failed", decrypt.stderr)
        self.assertEqual(out.read_bytes(), b"existing content")

    def test_short_input_fails_without_output_file(self) -> None:
        short = self.tmp / "short.bin"
        short.write_bytes(b"too short")
        out = self.tmp / "short.dec"
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--input", str(short), "--output", str(out),
        )
        self.assertEqual(decrypt.returncode, 1)
        self.assertIn("Authentication failed", decrypt.stderr)
        self.assertFalse(out.exists())

    def test_generated_key_gcm_roundtrip(self) -> None:
        plain = self.tmp / "gen.bin"
        encrypted = self.tmp / "gen.enc"
        decrypted = self.tmp / "gen.dec"
        data = b"generated key for gcm" * 3
        plain.write_bytes(data)
        encrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--aad", AAD, "--input", str(plain), "--output", str(encrypted),
        )
        self.assertEqual(encrypt.returncode, 0, encrypt.stderr)
        match = re.search(
            r"^\[INFO\] Generated random key: ([0-9a-f]{32})$",
            encrypt.stdout,
            re.M,
        )
        self.assertIsNotNone(match, encrypt.stdout)
        key_hex = match.group(1)
        decrypt = self.run_cli(
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", key_hex, "--aad", AAD,
            "--input", str(encrypted), "--output", str(decrypted),
        )
        self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
        self.assertEqual(decrypted.read_bytes(), data)

    def test_encrypt_ignores_iv_with_warning(self) -> None:
        nonce = "000000000000000000000000"
        data = b"iv on encrypt"
        plain, encrypted, result = self.encrypt(
            data, "ivwarn.bin", None, "--iv", nonce
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ignored during encryption", result.stderr)
        self.assertEqual(len(encrypted.read_bytes()), 12 + len(data) + 16)
        self.assertNotEqual(encrypted.read_bytes()[:12].hex(), nonce)

    def test_invalid_gcm_cli_arguments_return_2(self) -> None:
        plain = self.tmp / "args.bin"
        plain.write_bytes(b"args")
        cases = {
            "aad_on_cbc": [
                "--algorithm", "aes", "--mode", "cbc", "--encrypt",
                "--key", KEY, "--aad", "aabb",
                "--input", str(plain), "--output", str(self.tmp / "a1.bin"),
            ],
            "odd_aad": [
                "--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--key", KEY, "--aad", "abc",
                "--input", str(plain), "--output", str(self.tmp / "a2.bin"),
            ],
            "non_hex_aad": [
                "--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--key", KEY, "--aad", "zz",
                "--input", str(plain), "--output", str(self.tmp / "a3.bin"),
            ],
            "iv_16_bytes_for_gcm": [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--iv", "00" * 16,
                "--input", str(plain), "--output", str(self.tmp / "a4.bin"),
            ],
            "nonce_16_bytes_for_gcm": [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--nonce", "00" * 16,
                "--input", str(plain), "--output", str(self.tmp / "a5.bin"),
            ],
            "iv_and_nonce_conflict": [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--iv", "00" * 12, "--nonce", "00" * 12,
                "--input", str(plain), "--output", str(self.tmp / "a6.bin"),
            ],
            "nonce_on_cbc": [
                "--algorithm", "aes", "--mode", "cbc", "--decrypt",
                "--key", KEY, "--nonce", "00" * 12,
                "--input", str(plain), "--output", str(self.tmp / "a7.bin"),
            ],
        }
        for label, args in cases.items():
            with self.subTest(case=label):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse((self.tmp / f"a{list(cases).index(label) + 1}.bin").exists())


if __name__ == "__main__":
    unittest.main()
