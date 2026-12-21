"""Тесты: derive key."""

from __future__ import annotations

import unittest

from sprint_8.src.kdf.hkdf import derive_key
from sprint_8.src.mac.hmac import HMAC

MASTER = bytes((i * 19 + 7) % 256 for i in range(32))


class DeriveKeyTest(unittest.TestCase):
    def test_deterministic_result(self) -> None:
        for context in ("encryption", "authentication", "signing", "sub/key"):
            for length in (0, 1, 16, 31, 32, 33, 64, 100):
                with self.subTest(context=context, length=length):
                    first = derive_key(MASTER, context, length)
                    second = derive_key(MASTER, context, length)
                    third = derive_key(bytearray(MASTER), context, length)
                    self.assertEqual(first, second)
                    self.assertEqual(first, third)
                    self.assertEqual(len(first), length)

    def test_matches_manual_hmac_formula(self) -> None:
        for context in ("", "encryption", "context-с-юникодом", b"bytes"):
            with self.subTest(context=context):
                for length in (0, 1, 16, 31, 32, 33, 64, 96, 97, 150):
                    context_bytes = (
                        context.encode("utf-8")
                        if isinstance(context, str)
                        else context
                    )
                    expected = bytearray()
                    counter = 1
                    while len(expected) < length:
                        hasher = HMAC(MASTER)
                        hasher.update(context_bytes)
                        hasher.update(counter.to_bytes(4, "big"))
                        expected.extend(hasher.digest())
                        counter += 1
                    self.assertEqual(
                        derive_key(MASTER, context, length),
                        bytes(expected[:length]),
                    )

    def test_different_contexts_produce_different_keys(self) -> None:
        contexts = [
            "encryption",
            "authentication",
            "signing",
            "mac",
            "kdf",
            "encryption2",
            "encryptioN",
            " encryption",
            "encryption ",
            "контекст",
            "",
        ]
        keys = [derive_key(MASTER, context, 32) for context in contexts]
        self.assertEqual(len(set(keys)), len(contexts))
        for index, first in enumerate(keys):
            for second in keys[index + 1:]:
                self.assertNotEqual(first, second)
        self.assertNotEqual(
            derive_key(MASTER, "encryption", 64)[:32],
            derive_key(MASTER, "authentication", 64)[:32],
        )

    def test_str_and_bytes_context_are_equivalent(self) -> None:
        context = "уникальный-контекст"
        self.assertEqual(
            derive_key(MASTER, context, 48),
            derive_key(MASTER, context.encode("utf-8"), 48),
        )

    def test_different_master_keys_produce_different_keys(self) -> None:
        other = bytes([MASTER[0] ^ 1]) + MASTER[1:]
        self.assertNotEqual(
            derive_key(MASTER, "encryption", 32),
            derive_key(other, "encryption", 32),
        )
        self.assertNotEqual(
            derive_key(b"", "encryption", 32),
            derive_key(b"\x01", "encryption", 32),
        )

    def test_key_hierarchy(self) -> None:
        encryption = derive_key(MASTER, "encryption", 32)
        authentication = derive_key(MASTER, "authentication", 32)
        signing = derive_key(MASTER, "signing", 32)
        submaster = derive_key(MASTER, "submaster", 32)
        sub_encryption = derive_key(submaster, "encryption", 32)
        sub_authentication = derive_key(submaster, "authentication", 32)
        keys = [
            encryption,
            authentication,
            signing,
            submaster,
            sub_encryption,
            sub_authentication,
        ]
        self.assertEqual(len(set(keys)), len(keys))
        self.assertNotEqual(sub_encryption, encryption)
        self.assertNotEqual(sub_authentication, authentication)
        self.assertEqual(
            sub_encryption, derive_key(derive_key(MASTER, "submaster", 32), "encryption", 32)
        )

    def test_arbitrary_lengths(self) -> None:
        for length in (0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 100, 255, 256):
            with self.subTest(length=length):
                key = derive_key(MASTER, "length-context", length)
                self.assertEqual(len(key), length)
                self.assertEqual(key, derive_key(MASTER, "length-context", length))
        self.assertEqual(derive_key(MASTER, "zero", 0), b"")
        self.assertEqual(derive_key(MASTER, "default"), derive_key(MASTER, "default", 32))

    def test_invalid_arguments(self) -> None:
        master_errors = ("not bytes", 123, None)
        for master in master_errors:
            with self.subTest(master=master):
                with self.assertRaises(TypeError):
                    derive_key(master, "context", 32)
        context_errors = (123, None, 1.5)
        for context in context_errors:
            with self.subTest(context=context):
                with self.assertRaises(TypeError):
                    derive_key(MASTER, context, 32)
        with self.assertRaises(ValueError):
            derive_key(MASTER, "context", -1)
        with self.assertRaises(ValueError):
            derive_key(MASTER, "context", 32 * 0xFFFFFFFF + 1)
        length_type_errors = ("32", 1.5, True, None)
        for length in length_type_errors:
            with self.subTest(length=length):
                with self.assertRaises(TypeError):
                    derive_key(MASTER, "context", length)


if __name__ == "__main__":
    unittest.main()
