"""Тесты: cli parser."""

from __future__ import annotations

import unittest
from pathlib import Path

from sprint_8.src.cli_parser import CliError, parse_args

KEY = "3f9a7c21e4b86d05a1f2c3d4e5b60718"


def base_args(*extra: str) -> list[str]:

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

    def test_weak_key_all_zeros_warns(self) -> None:
        args = base_args("--encrypt")
        args[5] = "00" * 16
        config = parse_args(args)
        self.assertTrue(any("weak" in w for w in config.warnings))

    def test_weak_key_sequential_warns(self) -> None:
        args = base_args("--encrypt")
        args[5] = "000102030405060708090a0b0c0d0e0f"
        config = parse_args(args)
        self.assertTrue(any("sequential" in w for w in config.warnings))

    def test_weak_key_descending_warns(self) -> None:
        args = base_args("--encrypt")
        args[5] = "0f0e0d0c0b0a09080706050403020100"
        config = parse_args(args)
        self.assertTrue(any("descending" in w for w in config.warnings))

    def test_weak_key_repeating_pattern_warns(self) -> None:
        args = base_args("--encrypt")
        args[5] = "aabb" * 8
        config = parse_args(args)
        self.assertTrue(any("repeating" in w for w in config.warnings))

    def test_strong_key_has_no_warnings(self) -> None:
        config = parse_args(base_args("--encrypt"))
        self.assertEqual(config.warnings, ())

    def test_missing_key_allowed_for_encryption(self) -> None:
        args = base_args("--encrypt")
        del args[4:6]  # убираем --key и его значение
        self.assertIsNone(parse_args(args).key)

    def test_missing_key_rejected_for_decryption(self) -> None:
        args = base_args("--decrypt")
        del args[4:6]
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

    def test_new_modes_accepted(self) -> None:
        for mode in ("cbc", "cfb", "ofb", "ctr"):
            with self.subTest(mode=mode):
                args = base_args("--encrypt")
                args[3] = mode
                self.assertEqual(parse_args(args).mode, mode)

    def test_iv_used_for_decryption(self) -> None:
        iv = "aabbccddeeff00112233445566778899"
        args = base_args("--decrypt", "--iv", iv)
        args[3] = "cbc"
        config = parse_args(args)
        self.assertEqual(config.iv, bytes.fromhex(iv))
        self.assertEqual(config.warnings, ())

    def test_iv_is_optional_for_decryption(self) -> None:
        args = base_args("--decrypt")
        args[3] = "cbc"
        self.assertIsNone(parse_args(args).iv)

    def test_iv_ignored_with_warning_on_encryption(self) -> None:
        iv = "aabbccddeeff00112233445566778899"
        args = base_args("--encrypt", "--iv", iv)
        args[3] = "cbc"
        config = parse_args(args)
        self.assertIsNone(config.iv)
        self.assertTrue(any("ignored during encryption" in w for w in config.warnings))

    def test_iv_ignored_with_warning_for_ecb(self) -> None:
        iv = "aabbccddeeff00112233445566778899"
        config = parse_args(base_args("--decrypt", "--iv", iv))
        self.assertIsNone(config.iv)
        self.assertTrue(any("ecb" in w for w in config.warnings))

    def test_invalid_iv_length_rejected(self) -> None:
        args = base_args("--decrypt", "--iv", "1234")
        args[3] = "cbc"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_non_hex_iv_rejected(self) -> None:
        args = base_args("--decrypt", "--iv", "z" * 32)
        args[3] = "cbc"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_unsupported_algorithm(self) -> None:
        args = base_args("--encrypt")
        args[1] = "des"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_unsupported_mode(self) -> None:
        args = base_args("--encrypt")
        args[3] = "xts"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_gcm_mode_accepted_with_empty_aad_by_default(self) -> None:
        args = base_args("--encrypt")
        args[3] = "gcm"
        config = parse_args(args)
        self.assertEqual(config.mode, "gcm")
        self.assertEqual(config.aad, b"")

    def test_gcm_aad_parsed_from_hex(self) -> None:
        args = base_args("--encrypt", "--aad", "aabbccddeeff")
        args[3] = "gcm"
        config = parse_args(args)
        self.assertEqual(config.aad, bytes.fromhex("aabbccddeeff"))

    def test_gcm_empty_aad_string(self) -> None:
        args = base_args("--encrypt", "--aad", "")
        args[3] = "gcm"
        self.assertEqual(parse_args(args).aad, b"")

    def test_aad_rejected_for_non_gcm_mode(self) -> None:
        with self.assertRaises(CliError):
            parse_args(base_args("--encrypt", "--aad", "aabb"))
        args = base_args("--encrypt", "--aad", "aabb")
        args[3] = "cbc"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_gcm_invalid_aad_rejected(self) -> None:
        for bad in ("abc", "zz", "aa bb"):
            with self.subTest(aad=bad):
                args = base_args("--encrypt", "--aad", bad)
                args[3] = "gcm"
                with self.assertRaises(CliError):
                    parse_args(args)

    def test_gcm_decrypt_nonce_via_iv(self) -> None:
        nonce = "aabbccddeeff001122334455"
        args = base_args("--decrypt", "--iv", nonce)
        args[3] = "gcm"
        config = parse_args(args)
        self.assertEqual(config.iv, bytes.fromhex(nonce))
        self.assertEqual(config.warnings, ())

    def test_gcm_decrypt_nonce_via_nonce_alias(self) -> None:
        nonce = "aabbccddeeff001122334455"
        args = base_args("--decrypt", "--nonce", nonce)
        args[3] = "gcm"
        config = parse_args(args)
        self.assertEqual(config.iv, bytes.fromhex(nonce))
        self.assertEqual(config.warnings, ())

    def test_gcm_nonce_optional_for_decryption(self) -> None:
        args = base_args("--decrypt")
        args[3] = "gcm"
        self.assertIsNone(parse_args(args).iv)

    def test_gcm_wrong_nonce_length_rejected(self) -> None:
        for option in ("--iv", "--nonce"):
            for bad in ("1234", "aabbccddeeff00112233445566778899"):
                with self.subTest(option=option, bad=bad):
                    args = base_args("--decrypt", option, bad)
                    args[3] = "gcm"
                    with self.assertRaises(CliError):
                        parse_args(args)

    def test_nonce_alias_rejected_for_non_gcm_mode(self) -> None:
        nonce = "aabbccddeeff001122334455"
        args = base_args("--decrypt", "--nonce", nonce)
        args[3] = "cbc"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_iv_and_nonce_together_rejected(self) -> None:
        nonce = "aabbccddeeff001122334455"
        args = base_args("--decrypt", "--iv", nonce, "--nonce", nonce)
        args[3] = "gcm"
        with self.assertRaises(CliError):
            parse_args(args)

    def test_gcm_encrypt_ignores_iv_with_warning(self) -> None:
        nonce = "aabbccddeeff001122334455"
        for option in ("--iv", "--nonce"):
            with self.subTest(option=option):
                args = base_args("--encrypt", option, nonce)
                args[3] = "gcm"
                config = parse_args(args)
                self.assertIsNone(config.iv)
                self.assertTrue(
                    any("ignored during encryption" in w for w in config.warnings)
                )

    def test_output_equal_to_input_rejected(self) -> None:
        with self.assertRaises(CliError):
            parse_args(base_args("--encrypt", "--output", "plain.txt"))


if __name__ == "__main__":
    unittest.main()
