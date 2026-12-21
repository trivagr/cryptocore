"""Векторы NIST SP 800-38A для AES-128: ECB, CBC, CFB-128, OFB, CTR."""

from __future__ import annotations

import unittest

from Crypto.Cipher import AES

from sprint_8.src.models.cbc import cbc_decrypt, cbc_encrypt
from sprint_8.src.models.cfb import cfb_decrypt, cfb_encrypt
from sprint_8.src.models.common import BLOCK_SIZE
from sprint_8.src.models.ctr import ctr_decrypt, ctr_encrypt
from sprint_8.src.models.ecb import ecb_decrypt, ecb_encrypt
from sprint_8.src.models.ofb import ofb_decrypt, ofb_encrypt

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CTR_IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
EXPECTED = {
    "ecb": bytes.fromhex(
        "3ad77bb40d7a3660a89ecaf32466ef97"
        "f5d3d58503b9699de785895a96fdbaaf"
        "43b1cd7f598ece23881b00e3ed030688"
        "7b0c785e27e8ad3f8223207104725dd4"
    ),
    "cbc": bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7"
    ),
    "cfb": bytes.fromhex(
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "c8a64537a0b3a93fcde3cdad9f1ce58b"
        "26751f67a3cbb140b1808cf187a4f4df"
        "c04b05357c5d1c0eeac4c66f9ff7f2e6"
    ),
    "ofb": bytes.fromhex(
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "7789508d16918f03f53c52dac54ed825"
        "9740051e9c5fecf64344f7a82260edcc"
        "304c6528f659c77866a510d9c1d6ae5e"
    ),
    "ctr": bytes.fromhex(
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee"
    ),
}


class AesNistSp80038aTest(unittest.TestCase):
    def test_ecb_known_answer(self) -> None:
        encrypted = ecb_encrypt(PLAINTEXT, KEY)
        self.assertEqual(encrypted[:len(PLAINTEXT)], EXPECTED["ecb"])
        self.assertEqual(ecb_decrypt(encrypted, KEY), PLAINTEXT)
        padding_block = AES.new(KEY, AES.MODE_ECB).encrypt(
            b"\x10" * BLOCK_SIZE
        )
        self.assertEqual(encrypted[-BLOCK_SIZE:], padding_block)

    def test_cbc_known_answer(self) -> None:
        encrypted = cbc_encrypt(PLAINTEXT, KEY, IV)
        self.assertEqual(encrypted[:len(PLAINTEXT)], EXPECTED["cbc"])
        self.assertEqual(len(encrypted), len(PLAINTEXT) + BLOCK_SIZE)
        padding_plain = b"\x10" * BLOCK_SIZE
        padding_input = bytes(
            a ^ b for a, b in zip(EXPECTED["cbc"][-16:], padding_plain)
        )
        padding_block = AES.new(KEY, AES.MODE_ECB).encrypt(padding_input)
        self.assertEqual(encrypted[-BLOCK_SIZE:], padding_block)
        self.assertEqual(encrypted, EXPECTED["cbc"] + padding_block)
        self.assertEqual(cbc_decrypt(encrypted, KEY, IV), PLAINTEXT)

    def test_cfb_known_answer(self) -> None:
        self.assertEqual(cfb_encrypt(PLAINTEXT, KEY, IV), EXPECTED["cfb"])
        self.assertEqual(cfb_decrypt(EXPECTED["cfb"], KEY, IV), PLAINTEXT)

    def test_ofb_known_answer(self) -> None:
        self.assertEqual(ofb_encrypt(PLAINTEXT, KEY, IV), EXPECTED["ofb"])
        self.assertEqual(ofb_decrypt(EXPECTED["ofb"], KEY, IV), PLAINTEXT)

    def test_ctr_known_answer(self) -> None:
        self.assertEqual(
            ctr_encrypt(PLAINTEXT, KEY, CTR_IV), EXPECTED["ctr"]
        )
        self.assertEqual(
            ctr_decrypt(EXPECTED["ctr"], KEY, CTR_IV), PLAINTEXT
        )

    def test_known_answers_match_pycryptodome(self) -> None:
        self.assertEqual(
            AES.new(KEY, AES.MODE_ECB).encrypt(PLAINTEXT), EXPECTED["ecb"]
        )
        self.assertEqual(
            AES.new(KEY, AES.MODE_CBC, iv=IV).encrypt(PLAINTEXT),
            EXPECTED["cbc"],
        )
        self.assertEqual(
            AES.new(KEY, AES.MODE_CFB, iv=IV, segment_size=128).encrypt(
                PLAINTEXT
            ),
            EXPECTED["cfb"],
        )
        self.assertEqual(
            AES.new(KEY, AES.MODE_OFB, iv=IV).encrypt(PLAINTEXT),
            EXPECTED["ofb"],
        )
        self.assertEqual(
            AES.new(
                KEY,
                AES.MODE_CTR,
                nonce=b"",
                initial_value=int.from_bytes(CTR_IV, "big"),
            ).encrypt(PLAINTEXT),
            EXPECTED["ctr"],
        )

    def test_partial_final_block_stream_modes(self) -> None:
        for name, encrypt, decrypt in (
            ("cfb", cfb_encrypt, cfb_decrypt),
            ("ofb", ofb_encrypt, ofb_decrypt),
            ("ctr", ctr_encrypt, ctr_decrypt),
        ):
            with self.subTest(mode=name):
                iv = CTR_IV if name == "ctr" else IV
                prefix = PLAINTEXT[:37]
                encrypted = encrypt(prefix, KEY, iv)
                self.assertEqual(encrypted, EXPECTED[name][:37])
                self.assertEqual(decrypt(encrypted, KEY, iv), prefix)


if __name__ == "__main__":
    unittest.main()
