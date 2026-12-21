"""Тесты: dgst cli."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"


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


SHA256SUM = _find_tool("sha256sum")
SHA3SUM = _find_tool("sha3sum")
OPENSSL = _find_tool("openssl")
HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class DgstCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def write_file(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def run_cli(self, *args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, str(MAIN), "dgst", *args],
            cwd=ROOT,
            input=input_bytes,
            capture_output=True,
        )

    def test_sha256_output_format(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        expected_hash = hashlib.sha256(b"abc").hexdigest()
        result = self.run_cli("--algorithm", "sha256", "--input", str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected_hash}  {path}\n")
        self.assertEqual(result.stderr, b"")

    def test_sha3_256_output_format(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        expected_hash = hashlib.sha3_256(b"abc").hexdigest()
        result = self.run_cli("--algorithm", "sha3-256", "--input", str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected_hash}  {path}\n")

    def test_output_line_has_two_spaces_and_lowercase_hex(self) -> None:
        path = self.write_file("data.bin", bytes(range(256)) * 3)
        result = self.run_cli("--algorithm", "sha256", "--input", str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        line = result.stdout.decode()
        self.assertRegex(line, r"^[0-9a-f]{64}  .+\n$")
        self.assertEqual(line.count("  "), 1)

    def test_empty_file(self) -> None:
        path = self.write_file("empty.bin", b"")
        result_sha256 = self.run_cli("--algorithm", "sha256", "--input", str(path))
        result_sha3 = self.run_cli("--algorithm", "sha3-256", "--input", str(path))
        self.assertEqual(
            result_sha256.stdout.decode(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            f"  {path}\n",
        )
        self.assertEqual(
            result_sha3.stdout.decode(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
            f"  {path}\n",
        )

    def test_output_option_writes_same_as_stdout(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        stdout_result = self.run_cli("--algorithm", "sha3-256", "--input", str(path))
        out_file = self.tmp / "abc.sha3"
        file_result = self.run_cli(
            "--algorithm", "sha3-256", "--input", str(path), "--output", str(out_file)
        )
        self.assertEqual(file_result.returncode, 0, file_result.stderr)
        self.assertEqual(out_file.read_bytes(), stdout_result.stdout)
        self.assertEqual(file_result.stdout, b"")

    def test_stdin_input(self) -> None:
        expected = hashlib.sha256(b"abc").hexdigest()
        result = self.run_cli("--algorithm", "sha256", "--input", "-", input_bytes=b"abc")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{expected}  -\n")

    def test_chunked_file_matches_hashlib(self) -> None:
        data = bytes((i * 13) % 256 for i in range(20000))
        path = self.write_file("large.bin", data)
        for algorithm, hashlib_name in (("sha256", "sha256"), ("sha3-256", "sha3_256")):
            with self.subTest(algorithm=algorithm):
                expected = getattr(hashlib, hashlib_name)(data).hexdigest()
                result = self.run_cli("--algorithm", algorithm, "--input", str(path))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.decode(), f"{expected}  {path}\n")

    def test_missing_input_file(self) -> None:
        result = self.run_cli("--algorithm", "sha256", "--input", str(self.tmp / "missing.bin"))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"input file not found", result.stderr)

    def test_input_directory(self) -> None:
        result = self.run_cli("--algorithm", "sha256", "--input", str(self.tmp))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"is a directory", result.stderr)

    def test_output_in_missing_directory(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        result = self.run_cli(
            "--algorithm", "sha256", "--input", str(path),
            "--output", str(self.tmp / "no_such_dir" / "out.txt"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"output directory does not exist", result.stderr)

    def test_encryption_flags_rejected(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        bad_options = (
            ("--mode", "ecb"),
            ("--encrypt",),
            ("--decrypt",),
            ("--iv", "00" * 16),
        )
        for option in bad_options:
            with self.subTest(option=option):
                result = self.run_cli(
                    "--algorithm", "sha256", "--input", str(path), *option
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"unrecognized arguments", result.stderr)

    def test_key_without_hmac_rejected(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        result = self.run_cli(
            "--algorithm", "sha256", "--key", "00" * 16, "--input", str(path)
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--key is only allowed with --hmac", result.stderr)

    def test_unsupported_algorithm(self) -> None:
        path = self.write_file("abc.txt", b"abc")
        result = self.run_cli("--algorithm", "md5", "--input", str(path))
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"unsupported algorithm", result.stderr)

    @unittest.skipUnless(SHA256SUM, "sha256sum is not installed")
    def test_compatibility_with_sha256sum(self) -> None:
        data = bytes((i * 11) % 256 for i in range(5000))
        path = self.write_file("compat_sha256.bin", data)
        result = self.run_cli("--algorithm", "sha256", "--input", str(path))
        tool = subprocess.run([SHA256SUM, str(path)], capture_output=True)
        tool_hash = HEX64.search(tool.stdout.decode()).group(0).lower()
        our_hash = result.stdout.decode().split()[0]
        self.assertEqual(our_hash, tool_hash)

    @unittest.skipUnless(SHA3SUM, "sha3sum is not installed")
    def test_compatibility_with_sha3sum(self) -> None:
        data = bytes((i * 11) % 256 for i in range(5000))
        path = self.write_file("compat_sha3.bin", data)
        result = self.run_cli("--algorithm", "sha3-256", "--input", str(path))
        tool = subprocess.run([SHA3SUM, "-a", "256", str(path)], capture_output=True)
        tool_hash = HEX64.search(tool.stdout.decode()).group(0).lower()
        our_hash = result.stdout.decode().split()[0]
        self.assertEqual(our_hash, tool_hash)

    @unittest.skipUnless(OPENSSL, "openssl is not installed")
    def test_compatibility_with_openssl_sha3_256(self) -> None:
        data = bytes((i * 11) % 256 for i in range(5000))
        path = self.write_file("compat_openssl_sha3.bin", data)
        result = self.run_cli("--algorithm", "sha3-256", "--input", str(path))
        tool = subprocess.run(
            [OPENSSL, "dgst", "-sha3-256", str(path)], capture_output=True
        )
        tool_hash = HEX64.search(tool.stdout.decode()).group(0).lower()
        our_hash = result.stdout.decode().split()[0]
        self.assertEqual(our_hash, tool_hash)


if __name__ == "__main__":
    unittest.main()
