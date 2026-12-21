"""Модульные тесты main.py: выполнение CLI-операций в одном процессе."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sprint_8 import main as main_module

KEY = "3f9a7c21e4b86d05a1f2c3d4e5b60718"
KEY_BYTES = bytes.fromhex(KEY)


class StdoutProxy:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()
        self.text = io.StringIO()

    def write(self, data: str) -> int:
        return self.text.write(data)

    def flush(self) -> None:
        pass


class StdinProxy:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)


class BadStdinBuffer:
    def read(self, size: int = -1) -> bytes:
        raise OSError("stdin failure")


class StdinErrorProxy:
    def __init__(self) -> None:
        self.buffer = BadStdinBuffer()


class MainInProcessTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def call_main(
        self,
        argv: list[str],
        stdout: object | None = None,
        stdin: object | None = None,
    ) -> tuple[int, str, str, io.BytesIO | None]:
        stdout_stream = stdout if stdout is not None else io.StringIO()
        stderr_stream = io.StringIO()
        buffer_obj = getattr(stdout_stream, "buffer", None)
        stdout_value = getattr(stdout_stream, "text", stdout_stream)
        with mock.patch("sys.stdout", stdout_stream):
            with contextlib.redirect_stderr(stderr_stream):
                if stdin is not None:
                    with mock.patch("sys.stdin", stdin):
                        code = main_module.main(argv)
                else:
                    code = main_module.main(argv)
        text = (
            stdout_value.getvalue()
            if hasattr(stdout_value, "getvalue")
            else ""
        )
        return code, text, stderr_stream.getvalue(), buffer_obj

    def test_encrypt_decrypt_all_modes(self) -> None:
        data = bytes((i * 7) % 256 for i in range(37))
        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm"):
            with self.subTest(mode=mode):
                original = self.tmp / f"{mode}_plain.bin"
                encrypted = self.tmp / f"{mode}_cipher.bin"
                decrypted = self.tmp / f"{mode}_dec.bin"
                original.write_bytes(data)
                encrypt_args = [
                    "--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--key", KEY,
                    "--input", str(original), "--output", str(encrypted),
                ]
                if mode == "gcm":
                    encrypt_args.extend(["--aad", "aabbcc"])
                code, out, err, _ = self.call_main(encrypt_args)
                self.assertEqual(code, 0, err)
                self.assertEqual(out, "")
                self.assertEqual(err, "")

                decrypt_args = [
                    "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", KEY,
                    "--input", str(encrypted), "--output", str(decrypted),
                ]
                if mode == "gcm":
                    decrypt_args.extend(["--aad", "aabbcc"])
                code, out, err, _ = self.call_main(decrypt_args)
                self.assertEqual(code, 0, err)
                self.assertEqual(decrypted.read_bytes(), data)

    def test_cbc_decrypt_with_explicit_iv(self) -> None:
        data = b"explicit iv test data" * 2
        original = self.tmp / "plain.bin"
        encrypted = self.tmp / "cipher.bin"
        body = self.tmp / "body.bin"
        decrypted = self.tmp / "dec.bin"
        original.write_bytes(data)
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "cbc", "--encrypt",
                "--key", KEY,
                "--input", str(original), "--output", str(encrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        blob = encrypted.read_bytes()
        iv_hex = blob[:16].hex()
        body.write_bytes(blob[16:])
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "cbc", "--decrypt",
                "--key", KEY, "--iv", iv_hex,
                "--input", str(body), "--output", str(decrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(decrypted.read_bytes(), data)

    def test_gcm_explicit_nonce_variants(self) -> None:
        data = b"gcm explicit nonce data"
        original = self.tmp / "gcm_plain.bin"
        encrypted = self.tmp / "gcm_enc.bin"
        decrypted = self.tmp / "gcm_dec.bin"
        original.write_bytes(data)
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--key", KEY, "--aad", "aabb",
                "--input", str(original), "--output", str(encrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        blob = encrypted.read_bytes()
        nonce_hex = blob[:12].hex()
        body = self.tmp / "gcm_body.bin"
        body.write_bytes(blob[12:])

        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--aad", "aabb", "--iv", nonce_hex,
                "--input", str(body), "--output", str(decrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(decrypted.read_bytes(), data)

        decrypted2 = self.tmp / "gcm_dec2.bin"
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--aad", "aabb", "--nonce", nonce_hex,
                "--input", str(encrypted), "--output", str(decrypted2),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(decrypted2.read_bytes(), data)

        bad_out = self.tmp / "gcm_bad.bin"
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--aad", "aabb", "--nonce", "00" * 12,
                "--input", str(body), "--output", str(bad_out),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("Authentication failed", err)
        self.assertFalse(bad_out.exists())

    def test_generated_key_and_weak_key_warning(self) -> None:
        original = self.tmp / "plain.bin"
        encrypted = self.tmp / "enc.bin"
        decrypted = self.tmp / "dec.bin"
        original.write_bytes(b"generated key test")
        code, out, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ctr", "--encrypt",
                "--input", str(original), "--output", str(encrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        match = re.search(r"Generated random key: ([0-9a-f]{32})", out)
        self.assertIsNotNone(match, out)
        key_hex = match.group(1)
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ctr", "--decrypt",
                "--key", key_hex,
                "--input", str(encrypted), "--output", str(decrypted),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(decrypted.read_bytes(), b"generated key test")

        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", "00" * 16,
                "--input", str(original), "--output", str(self.tmp / "weak.bin"),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("weak", err)

    def test_normal_branch_error_codes(self) -> None:
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", KEY, "--input", str(self.tmp / "missing.bin"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("input file not found", err)

        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ecb", "--decrypt",
                "--input", str(self.tmp / "in.bin"),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("--key", err)

        broken = self.tmp / "broken.bin"
        broken.write_bytes(b"12345")
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ecb", "--decrypt",
                "--key", KEY, "--input", str(broken),
                "--output", str(self.tmp / "out.bin"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("multiple of 16", err)

        original = self.tmp / "plain2.bin"
        original.write_bytes(b"data")
        code, _, err, _ = self.call_main(
            [
                "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", KEY, "--input", str(original),
                "--output", str(self.tmp / "no_dir" / "out.bin"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("output directory does not exist", err)

    def test_normal_branch_csprng_error(self) -> None:
        original = self.tmp / "plain3.bin"
        original.write_bytes(b"data")
        with mock.patch(
            "sprint_8.main.generate_random_bytes",
            side_effect=main_module.CryptoError("entropy failure"),
        ):
            code, _, err, _ = self.call_main(
                [
                    "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                    "--input", str(original),
                    "--output", str(self.tmp / "out.bin"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("entropy failure", err)

    def test_dgst_hash_output_and_stdin(self) -> None:
        path = self.tmp / "abc.txt"
        path.write_bytes(b"abc")
        proxy = StdoutProxy()
        code, _, err, buffer_obj = self.call_main(
            ["dgst", "--algorithm", "sha256", "--input", str(path)],
            stdout=proxy,
        )
        self.assertEqual(code, 0, err)
        expected = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(
            buffer_obj.getvalue().decode().strip(), f"{expected}  {path}"
        )

        out_path = self.tmp / "digest.txt"
        code, _, err, _ = self.call_main(
            [
                "dgst", "--algorithm", "sha256", "--input", str(path),
                "--output", str(out_path),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out_path.read_text(encoding="utf-8").strip(),
            f"{expected}  {path}",
        )

        proxy = StdoutProxy()
        code, _, err, buffer_obj = self.call_main(
            ["dgst", "--algorithm", "sha3-256", "--input", "-"],
            stdout=proxy,
            stdin=StdinProxy(b"abc"),
        )
        self.assertEqual(code, 0, err)
        expected_sha3 = hashlib.sha3_256(b"abc").hexdigest()
        self.assertEqual(
            buffer_obj.getvalue().decode().strip(),
            f"{expected_sha3}  -",
        )

    def test_dgst_hmac_compute_and_verify(self) -> None:
        path = self.tmp / "message.bin"
        path.write_bytes(b"hmac message")
        mac_path = self.tmp / "mac.txt"
        key_hex = "00112233445566778899aabbccddeeff"
        code, _, err, _ = self.call_main(
            [
                "dgst", "--algorithm", "sha256", "--hmac",
                "--key", key_hex, "--input", str(path),
                "--output", str(mac_path),
            ]
        )
        self.assertEqual(code, 0, err)
        line = mac_path.read_text(encoding="utf-8").strip()
        self.assertEqual(line, f"{hashlib_hmac(b'hmac message', bytes.fromhex(key_hex))} {path}")

        code, out, err, _ = self.call_main(
            [
                "dgst", "--algorithm", "sha256", "--hmac",
                "--key", key_hex, "--input", str(path),
                "--verify", str(mac_path),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("[OK] HMAC verification successful", out)

        path.write_bytes(b"hmac messagf")
        code, _, err, _ = self.call_main(
            [
                "dgst", "--algorithm", "sha256", "--hmac",
                "--key", key_hex, "--input", str(path),
                "--verify", str(mac_path),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("[ERROR] HMAC verification failed", err)

        empty_mac = self.tmp / "empty_mac.txt"
        empty_mac.write_text("", encoding="utf-8")
        code, _, err, _ = self.call_main(
            [
                "dgst", "--algorithm", "sha256", "--hmac",
                "--key", key_hex, "--input", str(path),
                "--verify", str(empty_mac),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("expected HMAC file is empty", err)

    def test_dgst_error_branches(self) -> None:
        path = self.tmp / "abc.txt"
        path.write_bytes(b"abc")
        code, _, err, _ = self.call_main(
            ["dgst", "--algorithm", "md5", "--input", str(path)]
        )
        self.assertEqual(code, 2)
        self.assertIn("unsupported algorithm", err)

        code, _, err, _ = self.call_main(
            ["dgst", "--algorithm", "sha256", "--input", str(self.tmp / "missing")]
        )
        self.assertEqual(code, 1)
        self.assertIn("input file not found", err)

        code, _, err, _ = self.call_main(
            ["dgst", "--algorithm", "sha256", "--input", "-"],
            stdin=StdinErrorProxy(),
        )
        self.assertEqual(code, 1)
        self.assertIn("cannot read stdin", err)

    def test_derive_in_process(self) -> None:
        salt_hex = "0011223344556677"
        code, out, err, _ = self.call_main(
            [
                "derive", "--password", "pw",
                "--salt", salt_hex,
                "--iterations", "2", "--length", "16",
            ]
        )
        self.assertEqual(code, 0, err)
        expected = hashlib.pbkdf2_hmac(
            "sha256", b"pw", bytes.fromhex(salt_hex), 2, 16
        ).hex()
        self.assertEqual(out.strip(), f"{expected}  {salt_hex}")

        out_file = self.tmp / "derived.key"
        code, out, err, _ = self.call_main(
            [
                "derive", "--password", "pw",
                "--salt", salt_hex,
                "--iterations", "2", "--length", "16",
                "--output", str(out_file),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out_file.read_bytes(), bytes.fromhex(expected))

    def test_derive_error_branches(self) -> None:
        code, _, err, _ = self.call_main(["derive", "--iterations", "1"])
        self.assertEqual(code, 2)
        self.assertIn("cryptocore: error:", err)

        code, out, err, _ = self.call_main(
            [
                "derive", "--password", "pw",
                "--salt", "00", "--iterations", "1", "--length", "16",
                "--output", str(self.tmp / "missing_dir" / "key.bin"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("output directory does not exist", err)

        env = os.environ.copy()
        env.pop("CRYPTOCORE_IN_PROCESS_MISSING", None)
        with mock.patch.dict(os.environ, env, clear=True):
            code, _, err, _ = self.call_main(
                [
                    "derive", "--password-env", "CRYPTOCORE_IN_PROCESS_MISSING",
                    "--salt", "00", "--iterations", "1",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("environment variable is not set", err)

        with mock.patch(
            "sprint_8.main.resolve_salt",
            side_effect=main_module.CryptoError("salt entropy failure"),
        ):
            code, _, err, _ = self.call_main(
                ["derive", "--password", "pw", "--iterations", "1"]
            )
        self.assertEqual(code, 1)
        self.assertIn("salt entropy failure", err)


def hashlib_hmac(message: bytes, key: bytes) -> str:
    """Вычислить HMAC-SHA256 через стандартную библиотеку для сравнения."""
    import hmac as stdlib_hmac

    return stdlib_hmac.new(key, message, hashlib.sha256).hexdigest()


if __name__ == "__main__":
    unittest.main()
