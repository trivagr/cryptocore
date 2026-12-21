"""Тесты: hmac cli."""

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


class HmacCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def write_file(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def run_cli(
        self, *args: str, input_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, str(MAIN), "dgst", *args],
            cwd=ROOT,
            input=input_bytes,
            capture_output=True,
        )

    def test_rfc4231_case1_output_format(self) -> None:
        key_hex = "0b" * 20
        path = self.write_file("test_file.txt", b"Hi There")
        expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex, "--input", str(path)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected} {path}\n")
        self.assertEqual(result.stderr, b"")

    def test_output_option_and_verify_success(self) -> None:
        key_hex = "00112233445566778899aabbccddeeff"
        path = self.write_file("message.txt", b"original content")
        hmac_file = self.tmp / "expected_hmac.txt"
        expected = stdlib_hmac.new(
            bytes.fromhex(key_hex), b"original content", hashlib.sha256
        ).hexdigest()

        generated = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--output", str(hmac_file),
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        self.assertEqual(hmac_file.read_bytes(), f"{expected} {path}\n".encode())

        verified = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--verify", str(hmac_file),
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(
            verified.stdout.decode().strip(), "[OK] HMAC verification successful"
        )

    def test_verify_accepts_flexible_expected_file(self) -> None:
        key_hex = "00112233445566778899aabbccddeeff"
        path = self.write_file("message.txt", b"flexible format")
        expected = stdlib_hmac.new(
            bytes.fromhex(key_hex), b"flexible format", hashlib.sha256
        ).hexdigest()
        verify_file = self.tmp / "flex_hmac.txt"
        verify_file.write_text(
            f"   {expected.upper()}   another_name.txt\n", encoding="utf-8"
        )
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--verify", str(verify_file),
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verify_detects_modified_file(self) -> None:
        key_hex = "00112233445566778899aabbccddeeff"
        path = self.write_file("tamper.txt", b"original content")
        hmac_file = self.tmp / "tamper_hmac.txt"
        generated = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--output", str(hmac_file),
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)

        path.write_bytes(b"modifiec content")
        verified = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--verify", str(hmac_file),
        )
        self.assertEqual(verified.returncode, 1)
        self.assertIn(b"[ERROR] HMAC verification failed", verified.stderr)

    def test_verify_detects_wrong_key(self) -> None:
        path = self.write_file("message.txt", b"original content")
        hmac_file = self.tmp / "key_hmac.txt"
        generated = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", "00" * 16,
            "--input", str(path), "--output", str(hmac_file),
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)

        verified = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", "ff" * 16,
            "--input", str(path), "--verify", str(hmac_file),
        )
        self.assertEqual(verified.returncode, 1)
        self.assertIn(b"[ERROR] HMAC verification failed", verified.stderr)

    def test_key_sizes(self) -> None:
        data = bytes((i * 11) % 256 for i in range(500))
        path = self.write_file("keys.bin", data)
        for key_len in (16, 64, 100):
            key = bytes((i * 7) % 256 for i in range(key_len))
            key_hex = key.hex()
            expected = stdlib_hmac.new(key, data, hashlib.sha256).hexdigest()
            with self.subTest(key_len=key_len):
                result = self.run_cli(
                    "--algorithm", "sha256", "--hmac", "--key", key_hex,
                    "--input", str(path),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.decode(), f"{expected} {path}\n")
                verify_file = self.tmp / f"key_{key_len}.hmac"
                verify_file.write_bytes(result.stdout)
                verified = self.run_cli(
                    "--algorithm", "sha256", "--hmac", "--key", key_hex,
                    "--input", str(path), "--verify", str(verify_file),
                )
                self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_empty_file(self) -> None:
        key_hex = "00112233445566778899aabbccddeeff"
        path = self.write_file("empty.bin", b"")
        expected = stdlib_hmac.new(
            bytes.fromhex(key_hex), b"", hashlib.sha256
        ).hexdigest()
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--output", str(self.tmp / "empty.hmac"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.tmp / "empty.hmac").read_bytes(), f"{expected} {path}\n".encode()
        )
        verified = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(path), "--verify", str(self.tmp / "empty.hmac"),
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_stdin(self) -> None:
        key_hex = "0b" * 20
        expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", "-", input_bytes=b"Hi There",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected} -\n")

    def test_large_ish_file_matches_stdlib(self) -> None:
        key = bytes(range(32))
        data = bytes((i * 13) % 256 for i in range(20000))
        path = self.write_file("chunked.bin", data)
        expected = stdlib_hmac.new(key, data, hashlib.sha256).hexdigest()
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", key.hex(),
            "--input", str(path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected} {path}\n")

    def test_verify_missing_expected_file(self) -> None:
        path = self.write_file("message.txt", b"abc")
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", "00" * 16,
            "--input", str(path), "--verify", str(self.tmp / "missing.hmac"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"input file not found", result.stderr)

    def test_verify_empty_expected_file(self) -> None:
        path = self.write_file("message.txt", b"abc")
        empty_hmac = self.write_file("empty.hmac", b"")
        result = self.run_cli(
            "--algorithm", "sha256", "--hmac", "--key", "00" * 16,
            "--input", str(path), "--verify", str(empty_hmac),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"expected HMAC file is empty", result.stderr)

    def test_argument_errors(self) -> None:
        path = self.write_file("message.txt", b"abc")
        hmac_file = self.write_file("some.hmac", b"00" * 32)
        cases = (
            ("--algorithm", "sha256", "--hmac", "--input", str(path)),
            ("--algorithm", "sha256", "--key", "00" * 16, "--input", str(path)),
            ("--algorithm", "sha256", "--input", str(path), "--verify", str(hmac_file)),
            ("--algorithm", "sha3-256", "--hmac", "--key", "00" * 16, "--input", str(path)),
            ("--algorithm", "sha256", "--hmac", "--key", "abc", "--input", str(path)),
            ("--algorithm", "sha256", "--hmac", "--key", "zz", "--input", str(path)),
            (
                "--algorithm", "sha256", "--hmac", "--key", "00" * 16,
                "--input", str(path), "--verify", str(hmac_file),
                "--output", str(self.tmp / "out.hmac"),
            ),
        )
        for args in cases:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr)


if __name__ == "__main__":
    unittest.main()
