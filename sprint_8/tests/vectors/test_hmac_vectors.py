"""Тесты: hmac vectors."""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
import unittest

from sprint_8.src.hash.sha256 import SHA256
from sprint_8.src.mac.hmac import HMAC


class HmacVectorsTest(unittest.TestCase):
    def test_rfc4231_vectors(self) -> None:
        vectors = (
            (
                "0b" * 20,
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                "4a656665",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                "aa" * 20,
                bytes.fromhex("dd" * 50),
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                "0102030405060708090a0b0c0d0e0f10111213141516171819",
                bytes.fromhex("cd" * 50),
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                "aa" * 131,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                "aa" * 131,
                b"This is a test using a larger than block-size key and a larger "
                b"than block-size data. The key needs to be hashed before being "
                b"used by the HMAC algorithm.",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        )
        for index, (key_hex, data, expected) in enumerate(vectors, 1):
            key = bytes.fromhex(key_hex)
            with self.subTest(case=index):
                self.assertEqual(HMAC(key).compute(data), expected)
                stream = HMAC(key)
                for offset in range(0, len(data), 5):
                    stream.update(data[offset:offset + 5])
                self.assertEqual(stream.hexdigest(), expected)

    def test_matches_stdlib_for_various_key_sizes(self) -> None:
        data = bytes((i * 29) % 256 for i in range(1000))
        for key_len in (0, 1, 16, 63, 64, 65, 100, 131):
            key = bytes((i * 17) % 256 for i in range(key_len))
            with self.subTest(key_len=key_len):
                expected = stdlib_hmac.new(key, data, hashlib.sha256).hexdigest()
                self.assertEqual(HMAC(key).compute(data), expected)
                stream = HMAC(key)
                for offset in range(0, len(data), 37):
                    stream.update(data[offset:offset + 37])
                self.assertEqual(stream.hexdigest(), expected)

    def test_key_sizes_16_64_100_bytes(self) -> None:
        data = b"key size check"
        for key_len in (16, 64, 100):
            key = bytes((i * 7) % 256 for i in range(key_len))
            with self.subTest(key_len=key_len):
                expected = stdlib_hmac.new(key, data, hashlib.sha256).hexdigest()
                self.assertEqual(HMAC(key).compute(data), expected)

    def test_empty_message(self) -> None:
        key = b"secret"
        expected = stdlib_hmac.new(key, b"", hashlib.sha256).hexdigest()
        self.assertEqual(HMAC(key).compute(b""), expected)
        stream = HMAC(key)
        stream.update(b"")
        self.assertEqual(stream.hexdigest(), expected)

    def test_construction_matches_manual_ipad_opad(self) -> None:
        key = b"key"
        data = b"message"
        padded_key = key + b"\x00" * (64 - len(key))
        ipad = bytes(x ^ 0x36 for x in padded_key)
        opad = bytes(x ^ 0x5C for x in padded_key)
        inner = SHA256()
        inner.update(ipad)
        inner.update(data)
        outer = SHA256()
        outer.update(opad)
        outer.update(inner.digest())
        self.assertEqual(HMAC(key).compute(data), outer.hexdigest())

    def test_digest_is_non_destructive(self) -> None:
        hasher = HMAC(b"key")
        hasher.update(b"ab")
        first = hasher.hexdigest()
        hasher.update(b"c")
        second = hasher.hexdigest()
        self.assertEqual(
            first, stdlib_hmac.new(b"key", b"ab", hashlib.sha256).hexdigest()
        )
        self.assertEqual(
            second, stdlib_hmac.new(b"key", b"abc", hashlib.sha256).hexdigest()
        )

    def test_errors(self) -> None:
        with self.assertRaises(ValueError):
            HMAC(b"key", "sha1")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            HMAC("key")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            HMAC(b"key").update("text")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            HMAC(b"key").compute("text")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
