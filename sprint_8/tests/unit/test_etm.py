"""Тесты: etm."""

from __future__ import annotations

import unittest
from unittest import mock

from sprint_8.src.aead import AuthenticationError, EncryptThenMAC
from sprint_8.src.hash.sha256 import SHA256
from sprint_8.src.mac.hmac import HMAC
from sprint_8.src.models.cbc import cbc_encrypt
from sprint_8.src.models.cfb import cfb_encrypt
from sprint_8.src.models.common import CryptoError
from sprint_8.src.models.ctr import ctr_encrypt
from sprint_8.src.models.ofb import ofb_encrypt

RAW_ENCRYPT = {
    "ctr": ctr_encrypt,
    "cbc": cbc_encrypt,
    "cfb": cfb_encrypt,
    "ofb": ofb_encrypt,
}

MASTER = bytes((i * 19 + 3) % 256 for i in range(24))
IV = bytes((i * 11 + 7) % 256 for i in range(16))


class EncryptThenMacTest(unittest.TestCase):
    def test_roundtrip_all_modes_lengths_and_aad(self) -> None:
        for mode in ("ctr", "cbc", "cfb", "ofb"):
            for pt_len in (0, 1, 15, 16, 17, 64):
                for aad_len in (0, 1, 16, 37):
                    with self.subTest(
                        mode=mode, pt_len=pt_len, aad_len=aad_len
                    ):
                        pt = bytes((i * 7 + 1) % 256 for i in range(pt_len))
                        aad = bytes((i * 13 + 2) % 256 for i in range(aad_len))
                        enc = EncryptThenMAC(MASTER, mode, nonce=IV)
                        blob = enc.encrypt(pt, aad)
                        self.assertEqual(enc.tag_size, 32)
                        self.assertEqual(enc.nonce_size, 16)
                        raw_ct = RAW_ENCRYPT[mode](pt, enc._enc_key, IV)
                        self.assertEqual(blob, raw_ct + blob[-32:])
                        self.assertEqual(len(blob), len(raw_ct) + 32)
                        self.assertEqual(enc.decrypt(blob, aad), pt)
                        dec = EncryptThenMAC(MASTER, mode, nonce=IV)
                        self.assertEqual(dec.decrypt(blob, aad), pt)

    def test_key_separation_and_tag_formula(self) -> None:
        master = b"master key material for etm"
        aad = b"associated data"
        pt = b"encrypt then mac payload"
        enc = EncryptThenMAC(master, "ctr", nonce=IV)

        enc_hasher = SHA256()
        enc_hasher.update(master)
        enc_hasher.update(b"enc")
        expected_enc_key = enc_hasher.digest()[:16]
        mac_hasher = SHA256()
        mac_hasher.update(master)
        mac_hasher.update(b"mac")
        expected_mac_key = mac_hasher.digest()
        self.assertEqual(enc._enc_key, expected_enc_key)
        self.assertEqual(enc._mac_key, expected_mac_key)
        self.assertNotEqual(enc._enc_key, enc._mac_key)

        blob = enc.encrypt(pt, aad)
        ciphertext = blob[:-32]
        tag = blob[-32:]
        self.assertEqual(ciphertext, ctr_encrypt(pt, expected_enc_key, IV))
        hasher = HMAC(expected_mac_key)
        hasher.update(ciphertext)
        hasher.update(aad)
        self.assertEqual(tag, hasher.digest())

    def test_tag_covers_ciphertext_and_aad_not_plaintext(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        blob = enc.encrypt(b"first plaintext", b"aad")
        self.assertEqual(blob[:-32], ctr_encrypt(b"first plaintext", enc._enc_key, IV))
        other = EncryptThenMAC(MASTER, "ctr", nonce=IV).encrypt(
            b"second plaintext", b"aad"
        )
        self.assertNotEqual(blob[:-32], other[:-32])
        self.assertNotEqual(blob[-32:], other[-32:])

    def test_wrong_aad_raises_authentication_error(self) -> None:
        for mode in ("ctr", "cbc", "cfb", "ofb"):
            with self.subTest(mode=mode):
                enc = EncryptThenMAC(MASTER, mode, nonce=IV)
                blob = enc.encrypt(b"secret payload", b"correct aad")
                for wrong in (b"", b"correct aad!", b"correct aaD", b"wrong"):
                    with self.assertRaises(AuthenticationError):
                        enc.decrypt(blob, wrong)

    def test_tampered_ciphertext_and_tag_raise_authentication_error(self) -> None:
        for mode in ("ctr", "cbc", "cfb", "ofb"):
            with self.subTest(mode=mode):
                enc = EncryptThenMAC(MASTER, mode, nonce=IV)
                blob = enc.encrypt(b"secret payload", b"aad")
                ciphertext = blob[:-32]
                tag = blob[-32:]
                tampered_blobs = [
                    bytes([blob[0] ^ 1]) + blob[1:],
                    blob[:5] + bytes([blob[5] ^ 0x80]) + blob[6:],
                    ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]) + tag,
                    ciphertext + bytes([tag[0] ^ 1]) + tag[1:],
                    ciphertext + tag[:-1] + bytes([tag[-1] ^ 1]),
                    ciphertext + bytes(32),
                ]
                for tampered in tampered_blobs:
                    with self.assertRaises(AuthenticationError):
                        enc.decrypt(tampered, b"aad")

    def test_every_bit_flip_in_ctr_tag_is_detected(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        blob = enc.encrypt(b"authenticate every bit", b"aad")
        for bit in range(32 * 8):
            tampered = bytearray(blob)
            index = len(blob) - 32 + bit // 8
            tampered[index] ^= 1 << (bit % 8)
            with self.subTest(bit=bit):
                with self.assertRaises(AuthenticationError):
                    enc.decrypt(bytes(tampered), b"aad")

    def test_short_and_oversized_data_rejected(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        for length in (0, 1, 15, 31):
            with self.subTest(length=length):
                with self.assertRaises(AuthenticationError):
                    enc.decrypt(b"x" * length, b"")
        blob = enc.encrypt(b"payload", b"")
        for tampered in (b"x" + blob, blob + b"x", blob + b"\x00"):
            with self.assertRaises(AuthenticationError):
                enc.decrypt(tampered, b"")

    def test_wrong_master_key_raises_authentication_error(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        blob = enc.encrypt(b"secret", b"aad")
        wrong_master = bytes([MASTER[0] ^ 1]) + MASTER[1:]
        dec = EncryptThenMAC(wrong_master, "ctr", nonce=IV)
        with self.assertRaises(AuthenticationError):
            dec.decrypt(blob, b"aad")

    def test_tag_verified_before_decryption_step(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        blob = enc.encrypt(b"secret", b"aad")
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        with mock.patch.object(enc, "_decrypt_fn", return_value=b"ok") as step:
            with self.assertRaises(AuthenticationError):
                enc.decrypt(tampered, b"aad")
            step.assert_not_called()
            self.assertEqual(enc.decrypt(blob, b"aad"), b"ok")
            step.assert_called_once()

    def test_empty_plaintext_and_empty_aad(self) -> None:
        for mode in ("ctr", "cbc", "cfb", "ofb"):
            with self.subTest(mode=mode):
                enc = EncryptThenMAC(MASTER, mode, nonce=IV)
                blob = enc.encrypt(b"", b"")
                expected_ct = RAW_ENCRYPT[mode](b"", enc._enc_key, IV)
                self.assertEqual(len(blob), len(expected_ct) + 32)
                self.assertEqual(enc.decrypt(blob, b""), b"")
                with self.assertRaises(AuthenticationError):
                    enc.decrypt(blob, b"x")

    def test_random_nonces_are_16_bytes_and_unique(self) -> None:
        nonces = set()
        for _ in range(1000):
            enc = EncryptThenMAC(MASTER)
            self.assertEqual(len(enc.nonce), 16)
            nonces.add(enc.nonce)
        self.assertEqual(len(nonces), 1000)

    def test_explicit_nonce_is_deterministic(self) -> None:
        first = EncryptThenMAC(MASTER, "ctr", nonce=IV).encrypt(b"same", b"aad")
        second = EncryptThenMAC(MASTER, "ctr", nonce=IV).encrypt(b"same", b"aad")
        self.assertEqual(first, second)
        other = EncryptThenMAC(MASTER, "ctr", nonce=bytes([IV[0] ^ 1]) + IV[1:])
        self.assertNotEqual(
            first, other.encrypt(b"same", b"aad")
        )

    def test_cipher_mode_is_case_insensitive_and_defaults_to_ctr(self) -> None:
        default = EncryptThenMAC(MASTER, nonce=IV)
        upper = EncryptThenMAC(MASTER, "CTR", nonce=IV)
        self.assertEqual(default.cipher_mode, "ctr")
        self.assertEqual(upper.cipher_mode, "ctr")
        self.assertEqual(
            default.encrypt(b"case", b"aad"), upper.encrypt(b"case", b"aad")
        )

    def test_invalid_constructor_arguments(self) -> None:
        with self.assertRaises(TypeError):
            EncryptThenMAC("not bytes")
        with self.assertRaises(CryptoError):
            EncryptThenMAC(b"")
        with self.assertRaises(ValueError):
            EncryptThenMAC(MASTER, "gcm")
        with self.assertRaises(CryptoError):
            EncryptThenMAC(MASTER, "ctr", nonce=b"short")
        with self.assertRaises(CryptoError):
            EncryptThenMAC(MASTER, "ctr", nonce=b"x" * 17)

    def test_invalid_encrypt_decrypt_types(self) -> None:
        enc = EncryptThenMAC(MASTER, "ctr", nonce=IV)
        with self.assertRaises(TypeError):
            enc.encrypt("string", b"aad")
        with self.assertRaises(TypeError):
            enc.encrypt(b"data", "string")
        blob = enc.encrypt(b"data", b"aad")
        with self.assertRaises(TypeError):
            enc.decrypt("string", b"aad")
        with self.assertRaises(TypeError):
            enc.decrypt(blob, "string")


if __name__ == "__main__":
    unittest.main()
