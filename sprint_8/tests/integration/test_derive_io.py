"""Тесты: derive io."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sprint_8.main import run_derive
from sprint_8.src.cli_parser import (
    CliError,
    DeriveConfig,
    parse_derive_args,
)
from sprint_8.src.file_io import FileIOError
from sprint_8.src.kdf.key_io import (
    read_password,
    wipe_bytes,
    write_key_file,
)

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "main.py"
PASSWORD = "secret-Password-123!"
SALT_HEX = "00112233445566778899aabbccddeeff"


class KeyIoUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_read_password_from_string(self) -> None:
        buffer = read_password(password=PASSWORD)
        self.assertIsInstance(buffer, bytearray)
        self.assertEqual(buffer, PASSWORD.encode("utf-8"))
        self.assertEqual(read_password(password=""), bytearray())
        self.assertEqual(
            read_password(password="пароль"), bytearray("пароль".encode("utf-8"))
        )

    def test_read_password_from_file(self) -> None:
        cases = {
            "plain.txt": (b"file-secret", b"file-secret"),
            "lf.txt": (b"file-secret\n", b"file-secret"),
            "crlf.txt": (b"file-secret\r\n", b"file-secret"),
            "double.txt": (b"line1\nline2\n", b"line1\nline2"),
            "empty.txt": (b"", b""),
            "spaces.txt": (b"  pass with spaces  \n", b"  pass with spaces  "),
            "utf8.txt": ("пароль\n".encode("utf-8"), "пароль".encode("utf-8")),
        }
        for name, (content, expected) in cases.items():
            with self.subTest(name=name):
                path = self.tmp / name
                path.write_bytes(content)
                buffer = read_password(password_file=path)
                self.assertIsInstance(buffer, bytearray)
                self.assertEqual(buffer, expected)

    def test_read_password_file_errors(self) -> None:
        with self.assertRaises(FileIOError):
            read_password(password_file=self.tmp / "missing.txt")
        with self.assertRaises(FileIOError):
            read_password(password_file=self.tmp)

    def test_read_password_from_environment(self) -> None:
        with mock.patch.dict(
            os.environ, {"CRYPTOCORE_PW_TEST": "env-secret"}, clear=False
        ):
            buffer = read_password(password_env="CRYPTOCORE_PW_TEST")
        self.assertIsInstance(buffer, bytearray)
        self.assertEqual(buffer, b"env-secret")
        with mock.patch.dict(
            os.environ, {"CRYPTOCORE_PW_EMPTY": ""}, clear=False
        ):
            self.assertEqual(read_password(password_env="CRYPTOCORE_PW_EMPTY"), bytearray())
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                read_password(password_env="CRYPTOCORE_PW_MISSING")

    def test_read_password_requires_single_source(self) -> None:
        with self.assertRaises(ValueError):
            read_password()
        path = self.tmp / "pw.txt"
        path.write_bytes(b"pw")
        with self.assertRaises(ValueError):
            read_password(password="pw", password_file=path)
        with self.assertRaises(ValueError):
            read_password(password_file=path, password_env="PW")

    def test_wipe_bytes_zeroes_buffer_in_place(self) -> None:
        buffer = bytearray(b"top-secret-password")
        identity = id(buffer)
        wipe_bytes(buffer)
        self.assertEqual(id(buffer), identity)
        self.assertEqual(buffer, bytearray(len(b"top-secret-password")))
        self.assertEqual(bytes(buffer), b"\x00" * len("top-secret-password"))
        empty = bytearray()
        wipe_bytes(empty)
        self.assertEqual(empty, bytearray())

    def test_write_key_file_writes_raw_bytes_only(self) -> None:
        path = self.tmp / "raw.key"
        key = bytes(range(17))
        write_key_file(path, key)
        self.assertEqual(path.read_bytes(), key)
        self.assertEqual(len(path.read_bytes()), 17)
        write_key_file(path, b"\x01\x02")
        self.assertEqual(path.read_bytes(), b"\x01\x02")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["raw.key"])
        with self.assertRaises(FileIOError):
            write_key_file(self.tmp / "missing_dir" / "key.bin", key)
        with self.assertRaises(FileIOError):
            write_key_file(self.tmp, key)


class DeriveIOParserTest(unittest.TestCase):
    def test_password_file_option_parsed(self) -> None:
        config = parse_derive_args(
            ["--password-file", "pw.txt", "--iterations", "1"]
        )
        self.assertIsNone(config.password)
        self.assertEqual(config.password_file, Path("pw.txt"))
        self.assertIsNone(config.password_env)

    def test_password_env_option_parsed(self) -> None:
        config = parse_derive_args(["--password-env", "CRYPTOCORE_PW"])
        self.assertIsNone(config.password)
        self.assertIsNone(config.password_file)
        self.assertEqual(config.password_env, "CRYPTOCORE_PW")

    def test_password_sources_are_mutually_exclusive(self) -> None:
        cases = [
            ["--password", "pw", "--password-file", "pw.txt"],
            ["--password", "pw", "--password-env", "PW"],
            ["--password-file", "pw.txt", "--password-env", "PW"],
            ["--iterations", "1"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(CliError):
                    parse_derive_args(argv)

    def test_empty_password_file_and_env_names_rejected(self) -> None:
        with self.assertRaises(CliError):
            parse_derive_args(["--password-file", ""])
        with self.assertRaises(CliError):
            parse_derive_args(["--password-env", ""])


class DerivePasswordClearingTest(unittest.TestCase):
    def make_config(self) -> DeriveConfig:
        return DeriveConfig(
            algorithm="pbkdf2",
            password=PASSWORD,
            salt=bytes.fromhex(SALT_HEX[:32]),
            iterations=3,
            length=16,
        )

    def test_run_derive_wipes_password_after_kdf_use(self) -> None:
        config = self.make_config()
        captured: dict[str, object] = {}

        def fake_pbkdf2(password, salt, iterations, dklen):
            captured["password"] = password
            captured["salt"] = salt
            captured["iterations"] = iterations
            captured["dklen"] = dklen
            return b"\xaa" * dklen

        stdout = io.StringIO()
        with mock.patch(
            "sprint_8.main.pbkdf2_hmac_sha256", side_effect=fake_pbkdf2
        ):
            with contextlib.redirect_stdout(stdout):
                result = run_derive(config)

        self.assertEqual(result, 0)
        password_buffer = captured["password"]
        self.assertIsInstance(password_buffer, bytearray)
        self.assertEqual(
            bytes(password_buffer), b"\x00" * len(PASSWORD.encode("utf-8"))
        )
        self.assertEqual(captured["salt"], config.salt)
        self.assertEqual(captured["iterations"], 3)
        self.assertEqual(captured["dklen"], 16)
        self.assertEqual(
            stdout.getvalue().strip(),
            f"{'aa' * 16}  {config.salt.hex()}",
        )

    def test_run_derive_wipes_password_when_kdf_fails(self) -> None:
        config = self.make_config()
        captured: dict[str, object] = {}

        def failing_pbkdf2(password, salt, iterations, dklen):
            captured["password"] = password
            raise ValueError("kdf failure")

        with mock.patch(
            "sprint_8.main.pbkdf2_hmac_sha256", side_effect=failing_pbkdf2
        ):
            with self.assertRaises(ValueError):
                run_derive(config)

        password_buffer = captured["password"]
        self.assertIsInstance(password_buffer, bytearray)
        self.assertEqual(
            bytes(password_buffer), b"\x00" * len(PASSWORD.encode("utf-8"))
        )


class DeriveIOCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def run_cli(
        self, *args: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        process_env = os.environ.copy()
        if env is not None:
            process_env.update(env)
        return subprocess.run(
            [sys.executable, str(MAIN), "derive", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=process_env,
        )

    def reference_line(
        self, password: bytes, salt_hex: str, iterations: int, length: int
    ) -> str:
        key = hashlib.pbkdf2_hmac(
            "sha256", password, bytes.fromhex(salt_hex), iterations, length
        )
        return f"{key.hex()}  {salt_hex}"

    def test_password_file_matches_password_argument(self) -> None:
        for content in (
            PASSWORD.encode("utf-8"),
            (PASSWORD + "\n").encode("utf-8"),
            (PASSWORD + "\r\n").encode("utf-8"),
        ):
            with self.subTest(suffix=content[-2:]):
                path = self.tmp / "password.txt"
                path.write_bytes(content)
                from_arg = self.run_cli(
                    "--password", PASSWORD,
                    "--salt", SALT_HEX,
                    "--iterations", "3",
                    "--length", "24",
                )
                from_file = self.run_cli(
                    "--password-file", str(path),
                    "--salt", SALT_HEX,
                    "--iterations", "3",
                    "--length", "24",
                )
                self.assertEqual(from_arg.returncode, 0, from_arg.stderr)
                self.assertEqual(from_file.returncode, 0, from_file.stderr)
                self.assertEqual(from_file.stdout, from_arg.stdout)
                self.assertEqual(
                    from_file.stdout.strip(),
                    self.reference_line(
                        PASSWORD.encode("utf-8"), SALT_HEX, 3, 24
                    ),
                )

    def test_password_file_empty_and_unicode(self) -> None:
        empty = self.tmp / "empty.txt"
        empty.write_bytes(b"")
        result = self.run_cli(
            "--password-file", str(empty),
            "--salt", "aabb",
            "--iterations", "1",
            "--length", "16",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            self.reference_line(b"", "aabb", 1, 16),
        )

        unicode_file = self.tmp / "unicode.txt"
        unicode_file.write_bytes("пароль-файла\n".encode("utf-8"))
        result = self.run_cli(
            "--password-file", str(unicode_file),
            "--salt", "aabb",
            "--iterations", "1",
            "--length", "16",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            self.reference_line("пароль-файла".encode("utf-8"), "aabb", 1, 16),
        )

    def test_password_env_matches_password_argument(self) -> None:
        for password in (PASSWORD, "пароль-env", ""):
            with self.subTest(password=password):
                result = self.run_cli(
                    "--password-env", "CRYPTOCORE_TEST_PW",
                    "--salt", SALT_HEX,
                    "--iterations", "2",
                    "--length", "16",
                    env={"CRYPTOCORE_TEST_PW": password},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout.strip(),
                    self.reference_line(
                        password.encode("utf-8"), SALT_HEX, 2, 16
                    ),
                )

    def test_missing_password_file_returns_1(self) -> None:
        result = self.run_cli(
            "--password-file", str(self.tmp / "missing.txt"),
            "--salt", "aabb",
            "--iterations", "1",
            "--length", "16",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("input file not found", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_password_file_directory_returns_1(self) -> None:
        result = self.run_cli(
            "--password-file", str(self.tmp),
            "--salt", "aabb",
            "--iterations", "1",
            "--length", "16",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("input path is a directory", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_missing_password_env_returns_1(self) -> None:
        env = os.environ.copy()
        env.pop("CRYPTOCORE_DEFINITELY_MISSING_PW", None)
        result = subprocess.run(
            [
                sys.executable, str(MAIN), "derive",
                "--password-env", "CRYPTOCORE_DEFINITELY_MISSING_PW",
                "--salt", "aabb",
                "--iterations", "1",
                "--length", "16",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("environment variable is not set", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_mutually_exclusive_password_sources_return_2(self) -> None:
        pw_file = self.tmp / "pw.txt"
        pw_file.write_bytes(b"pw")
        cases = [
            ["--password", "x", "--password-file", str(pw_file)],
            ["--password", "x", "--password-env", "PW"],
            ["--password-file", str(pw_file), "--password-env", "PW"],
            ["--iterations", "1"],
        ]
        for args in cases:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("cryptocore: error:", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_output_writes_raw_key_without_salt(self) -> None:
        out = self.tmp / "derived.key"
        result = self.run_cli(
            "--password", PASSWORD,
            "--iterations", "2",
            "--length", "17",
            "--output", str(out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        key_hex, salt_hex = result.stdout.strip().split("  ")
        expected_salt_len = 32
        self.assertEqual(len(salt_hex), expected_salt_len)
        raw = out.read_bytes()
        self.assertEqual(len(raw), 17)
        self.assertEqual(raw, bytes.fromhex(key_hex))
        self.assertNotEqual(raw, key_hex.encode("ascii"))
        self.assertNotEqual(raw, (key_hex + salt_hex).encode("ascii"))
        self.assertEqual(
            raw,
            hashlib.pbkdf2_hmac(
                "sha256",
                PASSWORD.encode("utf-8"),
                bytes.fromhex(salt_hex),
                2,
                17,
            ),
        )

    def test_output_with_password_file_and_env(self) -> None:
        pw_file = self.tmp / "pw.txt"
        pw_file.write_bytes(b"file-pw\n")
        out_file = self.tmp / "from_file.key"
        result = self.run_cli(
            "--password-file", str(pw_file),
            "--salt", "00ff",
            "--iterations", "1",
            "--length", "32",
            "--output", str(out_file),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_key = hashlib.pbkdf2_hmac(
            "sha256", b"file-pw", bytes.fromhex("00ff"), 1, 32
        )
        self.assertEqual(out_file.read_bytes(), expected_key)

        out_env = self.tmp / "from_env.key"
        result = self.run_cli(
            "--password-env", "CRYPTOCORE_TEST_PW",
            "--salt", "00ff",
            "--iterations", "1",
            "--length", "32",
            "--output", str(out_env),
            env={"CRYPTOCORE_TEST_PW": "env-pw"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_env_key = hashlib.pbkdf2_hmac(
            "sha256", b"env-pw", bytes.fromhex("00ff"), 1, 32
        )
        self.assertEqual(out_env.read_bytes(), expected_env_key)


if __name__ == "__main__":
    unittest.main()
