"""Тесты: openssl compat."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"
KEY = "000102030405060708090a0b0c0d0e0f"
IV_HEX = "aabbccddeeff00112233445566778899"

MODES = {
    "ecb": "aes-128-ecb",
    "cbc": "aes-128-cbc",
    "cfb": "aes-128-cfb",
    "ofb": "aes-128-ofb",
    "ctr": "aes-128-ctr",
}


def find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    candidates = (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\Program Files (x86)\OpenSSL-Win32\bin\openssl.exe",
    )
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    return None


OPENSSL = find_openssl()


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class OpenSslCompatTest(unittest.TestCase):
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

    def run_openssl(self, algo: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [OPENSSL, "enc", f"-{algo}", *args],
            capture_output=True,
            text=True,
        )

    @staticmethod
    def plaintext(length: int) -> bytes:
        return bytes((i * 7) % 256 for i in range(length))

    def test_tool_then_openssl(self) -> None:
        for mode, algo in MODES.items():
            for length in (16, 37):
                with self.subTest(mode=mode, length=length):
                    plain = self.plaintext(length)
                    original = self.tmp / f"{mode}_{length}_plain.bin"
                    encrypted = self.tmp / f"{mode}_{length}_enc.bin"
                    original.write_bytes(plain)

                    encrypt = self.run_cli(
                        "--algorithm", "aes", "--mode", mode, "--encrypt",
                        "--key", KEY,
                        "--input", str(original), "--output", str(encrypted),
                    )
                    self.assertEqual(encrypt.returncode, 0, encrypt.stderr)

                    if mode == "ecb":
                        ciphertext_file = encrypted
                        iv_args: list[str] = []
                    else:
                        blob = encrypted.read_bytes()
                        iv = blob[:16]
                        ciphertext_file = self.tmp / f"{mode}_{length}_ct.bin"
                        ciphertext_file.write_bytes(blob[16:])
                        iv_args = ["-iv", iv.hex()]

                    decrypted = self.tmp / f"{mode}_{length}_ossl_dec.bin"
                    result = self.run_openssl(
                        algo, "-d", "-K", KEY, *iv_args,
                        "-in", str(ciphertext_file), "-out", str(decrypted),
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(decrypted.read_bytes(), plain)

    def test_openssl_then_tool(self) -> None:
        for mode, algo in MODES.items():
            for length in (16, 37):
                with self.subTest(mode=mode, length=length):
                    plain = self.plaintext(length)
                    original = self.tmp / f"{mode}_{length}_plain2.bin"
                    encrypted = self.tmp / f"{mode}_{length}_ossl_enc.bin"
                    decrypted = self.tmp / f"{mode}_{length}_tool_dec.bin"
                    original.write_bytes(plain)

                    if mode == "ecb":
                        iv_args: list[str] = []
                    else:
                        iv_args = ["-iv", IV_HEX]

                    result = self.run_openssl(
                        algo, "-K", KEY, *iv_args,
                        "-in", str(original), "-out", str(encrypted),
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

                    cli_args = [
                        "--algorithm", "aes", "--mode", mode, "--decrypt",
                        "--key", KEY,
                        "--input", str(encrypted), "--output", str(decrypted),
                    ]
                    if mode != "ecb":
                        cli_args.extend(["--iv", IV_HEX])

                    decrypt = self.run_cli(*cli_args)
                    self.assertEqual(decrypt.returncode, 0, decrypt.stderr)
                    self.assertEqual(decrypted.read_bytes(), plain)


if __name__ == "__main__":
    unittest.main()
