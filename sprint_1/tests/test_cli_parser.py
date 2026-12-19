from __future__ import annotations

import unittest
from pathlib import Path

from sprint_1.src.cli_parser import CliError, parse_args

KEY = "000102030405060708090a0b0c0d0e0f"


def base_args(*extra: str) -> list[str]:
    """Обязательные аргументы без флагов операции."""
    return [
        "--algorithm", "aes",
        "--mode", "ecb",
        "--key", KEY,
        "--input", "plain.txt",
        *extra,
    ]


class ParseArgsTest(unittest.TestCase):
    def test_encrypt_with_explicit_output(self) -> None:
        config = parse_args(base_args("--encrypt", "--output", "cipher.bin"))
        self.assertEqual(config.operation, "encrypt")
        self.assertTrue(config.is_encrypt)
        self.assertEqual(config.algorithm, "aes")
        self.assertEqual(config.mode, "ecb")
        self.assertEqual(config.key, bytes.fromhex(KEY))
        self.assertEqual(config.input_path, Path("plain.txt"))
        self.assertEqual(config.output_path, Path("cipher.bin"))

    def test_encrypt_default_output(self) -> None:
        config = parse_args(base_args("--encrypt"))
        self.assertEqual(config.output_path, Path("plain.txt.enc"))

    def test_decrypt_default_output(self) -> None:
        config = parse_args(base_args("--decrypt"))
        self.assertEqual(config.operation, "decrypt")
        self.assertFalse(config.is_encrypt)
        self.assertEqual(config.output_path, Path("plain.txt.dec"))

    def test_algorithm_is_case_insensitive(self) -> None:
        args = base_args("--encrypt")
        args[1] = "AES"
        self.assertEqual(parse_args(args).algorithm, "aes")

    def test_uppercase_hex_key(self) -> None:
        args = base_args("--encrypt")
        args[5] = KEY.upper()
        self.assertEqual(parse_args(args).key, bytes.fromhex(KEY))

    def test_missing_key(self) -> None:
        args = base_args("--encrypt")
        del args[4:6]  # убираем --key и его значение
        with self.assertRaises(CliError):
            parse_args(args)

    def test_short_key(self) -> None:
        args = base_args("--encrypt")
        args[5] = "0011"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_non_hex_key(self) -> None:
        args = base_args("--encrypt")
        args[5] = "z" * 32
        with self.assertRaises(CliError):
            parse_args(args)

    def test_both_encrypt_and_decrypt_rejected(self) -> None:
        with self.assertRaises(CliError):
            parse_args(base_args("--encrypt", "--decrypt"))

    def test_operation_is_required(self) -> None:
        with self.assertRaises(CliError):
            parse_args(base_args())

    def test_unsupported_algorithm(self) -> None:
        args = base_args("--encrypt")
        args[1] = "des"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_unsupported_mode(self) -> None:
        args = base_args("--encrypt")
        args[3] = "cbc"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_output_equal_to_input_rejected(self) -> None:
        with self.assertRaises(CliError):
            parse_args(base_args("--encrypt", "--output", "plain.txt"))


if __name__ == "__main__":
    unittest.main()
