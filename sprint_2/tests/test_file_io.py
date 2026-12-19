from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sprint_2.src.file_io import FileIOError, read_file, write_file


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


if __name__ == "__main__":
    unittest.main()
