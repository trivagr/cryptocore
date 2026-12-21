"""Тесты: pbkdf2 vectors."""

from __future__ import annotations

import hashlib
import unittest

from sprint_8.src.kdf.pbkdf2 import pbkdf2_hmac_sha256

PBKDF2_SHA256_VECTORS = [
    {
        "name": "password_salt_1_20",
        "password": b"password",
        "salt": b"salt",
        "iterations": 1,
        "dklen": 20,
        "expected": "120fb6cffcf8b32c43e7225256c4f837a86548c9",
    },
    {
        "name": "password_salt_2_20",
        "password": b"password",
        "salt": b"salt",
        "iterations": 2,
        "dklen": 20,
        "expected": "ae4d0c95af6b46d32d0adff928f06dd02a303f8e",
    },
    {
        "name": "password_salt_4096_20",
        "password": b"password",
        "salt": b"salt",
        "iterations": 4096,
        "dklen": 20,
        "expected": "c5e478d59288c841aa530db6845c4c8d962893a0",
    },
    {
        "name": "password_salt_4096_32",
        "password": b"password",
        "salt": b"salt",
        "iterations": 4096,
        "dklen": 32,
        "expected": (
            "c5e478d59288c841aa530db6845c4c8d"
            "962893a001ce4e11a4963873aa98134a"
        ),
    },
    {
        "name": "long_password_and_salt_4096_25",
        "password": b"passwordPASSWORDpassword",
        "salt": b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        "iterations": 4096,
        "dklen": 25,
        "expected": "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c",
    },
    {
        "name": "rfc7914_pbkdf2_sha256_vector",
        "password": b"passwd",
        "salt": b"salt",
        "iterations": 1,
        "dklen": 64,
        "expected": (
            "55ac046e56e3089fec1691c22544b605"
            "f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef31"
            "7c71b845b1e30bd509112041d3a19783"
        ),
    },
    {
        "name": "null_bytes_password_and_salt",
        "password": b"pass\x00word",
        "salt": b"sa\x00lt",
        "iterations": 4096,
        "dklen": 16,
        "expected": "89b69d0516f829893c696226650a8687",
    },
]


class Pbkdf2VectorsTest(unittest.TestCase):
    def test_known_answers(self) -> None:
        for vector in PBKDF2_SHA256_VECTORS:
            with self.subTest(vector=vector["name"]):
                actual = pbkdf2_hmac_sha256(
                    vector["password"],
                    vector["salt"],
                    vector["iterations"],
                    vector["dklen"],
                )
                expected = bytes.fromhex(vector["expected"])
                self.assertEqual(actual, expected)
                self.assertEqual(len(actual), vector["dklen"])

    def test_known_answers_match_hashlib(self) -> None:
        for vector in PBKDF2_SHA256_VECTORS:
            with self.subTest(vector=vector["name"]):
                expected = hashlib.pbkdf2_hmac(
                    "sha256",
                    vector["password"],
                    vector["salt"],
                    vector["iterations"],
                    vector["dklen"],
                )
                self.assertEqual(
                    pbkdf2_hmac_sha256(
                        vector["password"],
                        vector["salt"],
                        vector["iterations"],
                        vector["dklen"],
                    ),
                    expected,
                )

    def test_repeated_calls_are_deterministic(self) -> None:
        params = (b"determinism", b"fixed-salt", 25, 32)
        first = pbkdf2_hmac_sha256(*params)
        for _ in range(5):
            self.assertEqual(pbkdf2_hmac_sha256(*params), first)
        self.assertNotEqual(
            pbkdf2_hmac_sha256(b"determinism", b"fixed-salT", 25, 32), first
        )
        self.assertNotEqual(
            pbkdf2_hmac_sha256(b"determinism", b"fixed-salt", 26, 32), first
        )
        self.assertNotEqual(
            pbkdf2_hmac_sha256(b"determinisn", b"fixed-salt", 25, 32), first
        )

    def test_key_lengths_one_to_hundred(self) -> None:
        password = b"length-test-password"
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        for length in range(1, 101):
            with self.subTest(length=length):
                actual = pbkdf2_hmac_sha256(password, salt, 1, length)
                expected = hashlib.pbkdf2_hmac(
                    "sha256", password, salt, 1, length
                )
                self.assertEqual(len(actual), length)
                self.assertEqual(actual, expected)

    def test_multi_block_lengths(self) -> None:
        password = b"multi-block"
        salt = b"multi-salt"
        for length in (31, 32, 33, 63, 64, 65, 96, 97, 128, 255, 256):
            with self.subTest(length=length):
                actual = pbkdf2_hmac_sha256(password, salt, 2, length)
                self.assertEqual(
                    actual,
                    hashlib.pbkdf2_hmac("sha256", password, salt, 2, length),
                )

    def test_arbitrary_password_and_salt_lengths(self) -> None:
        for length in (0, 1, 15, 16, 63, 64, 65, 100, 256):
            password = bytes((i * 7 + 1) % 256 for i in range(length))
            with self.subTest(field="password", length=length):
                actual = pbkdf2_hmac_sha256(password, b"salt", 2, 32)
                self.assertEqual(
                    actual,
                    hashlib.pbkdf2_hmac("sha256", password, b"salt", 2, 32),
                )
            salt = bytes((i * 11 + 3) % 256 for i in range(length))
            with self.subTest(field="salt", length=length):
                actual = pbkdf2_hmac_sha256(b"password", salt, 2, 32)
                self.assertEqual(
                    actual,
                    hashlib.pbkdf2_hmac("sha256", b"password", salt, 2, 32),
                )

    def test_iterations_one_two_and_larger(self) -> None:
        password = b"iterations"
        salt = b"iterations-salt"
        for iterations in (1, 2, 3, 10, 100, 1000):
            with self.subTest(iterations=iterations):
                self.assertEqual(
                    pbkdf2_hmac_sha256(password, salt, iterations, 48),
                    hashlib.pbkdf2_hmac(
                        "sha256", password, salt, iterations, 48
                    ),
                )

    def test_string_and_buffer_inputs(self) -> None:
        expected = hashlib.pbkdf2_hmac(
            "sha256", b"password", b"salt", 2, 20
        )
        self.assertEqual(pbkdf2_hmac_sha256("password", "salt", 2, 20), expected)
        self.assertEqual(
            pbkdf2_hmac_sha256("password", "73616c74", 2, 20), expected
        )
        self.assertEqual(
            pbkdf2_hmac_sha256(
                bytearray(b"password"), memoryview(b"salt"), 2, 20
            ),
            expected,
        )
        unicode_expected = hashlib.pbkdf2_hmac(
            "sha256", "пароль".encode("utf-8"), b"salt", 2, 20
        )
        self.assertEqual(
            pbkdf2_hmac_sha256("пароль", "salt", 2, 20), unicode_expected
        )

    def test_empty_password_and_salt(self) -> None:
        for password, salt in (
            (b"", b""),
            (b"", b"salt"),
            (b"password", b""),
            ("", ""),
        ):
            with self.subTest(password=password, salt=salt):
                actual = pbkdf2_hmac_sha256(password, salt, 3, 32)
                pwd_bytes = (
                    password.encode("utf-8")
                    if isinstance(password, str)
                    else password
                )
                salt_bytes = (
                    salt.encode("utf-8") if isinstance(salt, str) else salt
                )
                self.assertEqual(
                    actual,
                    hashlib.pbkdf2_hmac(
                        "sha256", pwd_bytes, salt_bytes, 3, 32
                    ),
                )

    def test_invalid_arguments(self) -> None:
        value_errors = [
            (b"pw", b"salt", 0, 32),
            (b"pw", b"salt", -1, 32),
            (b"pw", b"salt", 1, 0),
            (b"pw", b"salt", 1, -5),
        ]
        for args in value_errors:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(*args)
        type_errors = [
            (123, b"salt", 1, 32),
            (None, b"salt", 1, 32),
            (b"pw", 123, 1, 32),
            (b"pw", None, 1, 32),
            (b"pw", b"salt", "1", 32),
            (b"pw", b"salt", True, 32),
            (b"pw", b"salt", 1, "32"),
            (b"pw", b"salt", 1, False),
            (b"pw", b"salt", 1, 1.5),
        ]
        for args in type_errors:
            with self.subTest(args=args):
                with self.assertRaises(TypeError):
                    pbkdf2_hmac_sha256(*args)


if __name__ == "__main__":
    unittest.main()
