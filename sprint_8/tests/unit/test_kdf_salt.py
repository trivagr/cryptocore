"""Тесты: kdf salt."""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from sprint_8.main import run_derive
from sprint_8.src.cli_parser import DeriveConfig
from sprint_8.src.kdf import (
    DEFAULT_SALT_BYTES,
    generate_salt,
    resolve_salt,
)


class SaltGenerationTest(unittest.TestCase):
    def test_default_salt_is_16_bytes(self) -> None:
        self.assertEqual(DEFAULT_SALT_BYTES, 16)
        for _ in range(10):
            salt = generate_salt()
            self.assertIsInstance(salt, bytes)
            self.assertEqual(len(salt), 16)

    def test_resolve_salt_generates_when_missing(self) -> None:
        salt = resolve_salt(None)
        self.assertIsInstance(salt, bytes)
        self.assertEqual(len(salt), 16)
        self.assertEqual(resolve_salt(b"fixed"), b"fixed")
        self.assertEqual(resolve_salt(bytearray(b"fixed")), b"fixed")
        self.assertEqual(resolve_salt(memoryview(b"fixed")), b"fixed")

    def test_custom_salt_sizes(self) -> None:
        for size in (1, 8, 16, 32, 64):
            with self.subTest(size=size):
                salt = generate_salt(size)
                self.assertEqual(len(salt), size)
        for bad_size in (0, -1, -16):
            with self.subTest(size=bad_size):
                with self.assertRaises(ValueError):
                    generate_salt(bad_size)
        for bad_size in ("16", 16.0, True, None):
            with self.subTest(size=bad_size):
                with self.assertRaises(TypeError):
                    generate_salt(bad_size)
        with self.assertRaises(TypeError):
            resolve_salt("fixed")

    def test_1000_random_salts_are_unique_and_random(self) -> None:
        salts = [generate_salt() for _ in range(1000)]
        self.assertEqual(len(salts), 1000)
        self.assertTrue(all(len(salt) == 16 for salt in salts))
        self.assertEqual(len(set(salts)), 1000)
        self.assertEqual(len({salt[:4] for salt in salts}), 1000)
        all_bytes = set().union(*salts)
        self.assertGreater(len(all_bytes), 200)

    def test_1000_run_derive_random_salts_are_unique(self) -> None:
        config = DeriveConfig(
            algorithm="pbkdf2",
            password="pw",
            salt=None,
            iterations=1,
            length=1,
        )
        salts = set()
        stdout = io.StringIO()
        with mock.patch(
            "sprint_8.main.pbkdf2_hmac_sha256", return_value=b"\x00"
        ):
            with contextlib.redirect_stdout(stdout):
                for _ in range(1000):
                    self.assertEqual(run_derive(config), 0)
        for line in stdout.getvalue().splitlines():
            key_hex, salt_hex = line.split("  ")
            self.assertEqual(key_hex, "00")
            self.assertEqual(len(salt_hex), 32)
            salts.add(salt_hex)
        self.assertEqual(len(salts), 1000)


if __name__ == "__main__":
    unittest.main()
