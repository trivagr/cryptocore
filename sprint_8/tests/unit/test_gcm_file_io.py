"""Тесты: gcm file io."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sprint_8.src.aead import (
    AuthenticationError,
    GCM_MIN_CONTAINER_SIZE,
    GCM_NONCE_SIZE,
    GCM_TAG_SIZE,
    pack_gcm_container,
    read_gcm_file,
    unpack_gcm_container,
    write_gcm_file,
)
from sprint_8.src.file_io import FileIOError


class GcmContainerTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_pack_layout_is_nonce_ciphertext_tag(self) -> None:
        nonce = bytes(range(12))
        for length in (0, 1, 15, 16, 17, 64):
            with self.subTest(length=length):
                ciphertext = bytes((i * 7) % 256 for i in range(length))
                tag = bytes(range(240, 256))
                container = pack_gcm_container(nonce, ciphertext, tag)
                self.assertEqual(len(container), 12 + length + 16)
                self.assertEqual(container[:12], nonce)
                self.assertEqual(container[12:12 + length], ciphertext)
                self.assertEqual(container[12 + length:], tag)
                self.assertEqual(container[-16:], tag)
                self.assertEqual(
                    unpack_gcm_container(container), (nonce, ciphertext, tag)
                )

    def test_unpack_too_short_raises_authentication_error(self) -> None:
        minimum = GCM_NONCE_SIZE + GCM_TAG_SIZE
        self.assertEqual(minimum, GCM_MIN_CONTAINER_SIZE)
        for length in (0, 1, 12, 27):
            with self.subTest(length=length):
                with self.assertRaises(AuthenticationError):
                    unpack_gcm_container(b"x" * length)

    def test_unpack_minimum_size_has_empty_ciphertext(self) -> None:
        nonce = b"n" * 12
        tag = b"t" * 16
        self.assertEqual(
            unpack_gcm_container(nonce + tag), (nonce, b"", tag)
        )

    def test_pack_validates_nonce_and_tag_sizes_and_types(self) -> None:
        nonce = b"n" * 12
        tag = b"t" * 16
        with self.assertRaises(ValueError):
            pack_gcm_container(b"n" * 11, b"ct", tag)
        with self.assertRaises(ValueError):
            pack_gcm_container(nonce, b"ct", b"t" * 15)
        with self.assertRaises(TypeError):
            pack_gcm_container("not-bytes", b"ct", tag)
        with self.assertRaises(TypeError):
            unpack_gcm_container("not-bytes")

    def test_pack_and_unpack_accept_bytearray_and_memoryview(self) -> None:
        nonce = bytearray(b"n" * 12)
        ciphertext = memoryview(b"ciphertext")
        tag = bytearray(b"t" * 16)
        container = pack_gcm_container(nonce, ciphertext, tag)
        self.assertEqual(
            unpack_gcm_container(bytearray(container)),
            (bytes(nonce), b"ciphertext", bytes(tag)),
        )

    def test_write_and_read_gcm_file(self) -> None:
        path = self.tmp / "cipher.bin"
        nonce = bytes(range(12))
        ciphertext = bytes((i * 3) % 256 for i in range(37))
        tag = bytes(range(16))
        write_gcm_file(path, nonce, ciphertext, tag)
        self.assertEqual(path.read_bytes(), nonce + ciphertext + tag)
        self.assertEqual(read_gcm_file(path), (nonce, ciphertext, tag))
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["cipher.bin"])

    def test_write_gcm_file_empty_ciphertext(self) -> None:
        path = self.tmp / "empty_ct.bin"
        nonce = b"\x00" * 12
        tag = b"\xff" * 16
        write_gcm_file(path, nonce, b"", tag)
        self.assertEqual(path.read_bytes(), nonce + tag)
        self.assertEqual(read_gcm_file(path), (nonce, b"", tag))

    def test_write_gcm_file_overwrites_existing(self) -> None:
        path = self.tmp / "cipher.bin"
        path.write_bytes(b"old")
        write_gcm_file(path, b"n" * 12, b"new", b"t" * 16)
        self.assertEqual(path.read_bytes(), b"n" * 12 + b"new" + b"t" * 16)
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["cipher.bin"])

    def test_read_gcm_file_short_and_missing(self) -> None:
        short = self.tmp / "short.bin"
        short.write_bytes(b"x" * 27)
        with self.assertRaises(AuthenticationError):
            read_gcm_file(short)
        with self.assertRaises(FileIOError):
            read_gcm_file(self.tmp / "missing.bin")
        with self.assertRaises(FileIOError):
            read_gcm_file(self.tmp)

    def test_write_gcm_file_errors(self) -> None:
        with self.assertRaises(FileIOError):
            write_gcm_file(self.tmp, b"n" * 12, b"ct", b"t" * 16)
        with self.assertRaises(FileIOError):
            write_gcm_file(
                self.tmp / "no_such_dir" / "out.bin",
                b"n" * 12,
                b"ct",
                b"t" * 16,
            )
        with self.assertRaises(ValueError):
            write_gcm_file(self.tmp / "bad.bin", b"n" * 12, b"ct", b"t" * 15)
        self.assertFalse((self.tmp / "bad.bin").exists())


if __name__ == "__main__":
    unittest.main()
