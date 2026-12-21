"""Тесты: file io."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sprint_8.src.file_io import (
    FileIOError,
    read_file,
    write_file,
    write_file_atomic,
)


class FileIOTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_binary_round_trip(self) -> None:
        data = bytes(range(256)) * 2 + b"\x00\xff"
        path = self.tmp / "data.bin"
        write_file(path, data)
        self.assertEqual(read_file(path), data)

    def test_empty_file_round_trip(self) -> None:
        path = self.tmp / "empty.bin"
        write_file(path, b"")
        self.assertEqual(read_file(path), b"")

    def test_overwrite_existing_file(self) -> None:
        path = self.tmp / "data.bin"
        write_file(path, b"first")
        write_file(path, b"second")
        self.assertEqual(read_file(path), b"second")

    def test_read_missing_file(self) -> None:
        with self.assertRaises(FileIOError):
            read_file(self.tmp / "missing.bin")

    def test_read_directory(self) -> None:
        with self.assertRaises(FileIOError):
            read_file(self.tmp)

    def test_write_to_directory(self) -> None:
        with self.assertRaises(FileIOError):
            write_file(self.tmp, b"x")

    def test_write_into_missing_directory(self) -> None:
        with self.assertRaises(FileIOError):
            write_file(self.tmp / "no_such_dir" / "file.bin", b"x")

    def test_atomic_write_round_trip_and_overwrite(self) -> None:
        path = self.tmp / "atomic.bin"
        write_file_atomic(path, b"first")
        self.assertEqual(read_file(path), b"first")
        write_file_atomic(path, b"")
        self.assertEqual(read_file(path), b"")
        data = bytes(range(256))
        write_file_atomic(path, data)
        self.assertEqual(read_file(path), data)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["atomic.bin"])

    def test_atomic_write_replaces_existing_without_leftover_temps(self) -> None:
        path = self.tmp / "target.bin"
        path.write_bytes(b"old content")
        write_file_atomic(path, b"new content")
        self.assertEqual(path.read_bytes(), b"new content")
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["target.bin"])

    def test_atomic_write_cleans_temp_on_replace_failure(self) -> None:
        path = self.tmp / "target.bin"
        path.write_bytes(b"old content")
        with mock.patch(
            "sprint_8.src.file_io.os.replace", side_effect=OSError("disk full")
        ):
            with self.assertRaises(FileIOError):
                write_file_atomic(path, b"new content")
        self.assertEqual(path.read_bytes(), b"old content")
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["target.bin"])

    def test_atomic_write_missing_directory_and_directory_target(self) -> None:
        missing = self.tmp / "no_such_dir" / "file.bin"
        with self.assertRaises(FileIOError):
            write_file_atomic(missing, b"x")
        with self.assertRaises(FileIOError):
            write_file_atomic(self.tmp, b"x")


if __name__ == "__main__":
    unittest.main()
