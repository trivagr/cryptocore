"""Тесты: gcm compat."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from Crypto.Cipher import AES

from sprint_8.src.models.gcm import GCM


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for base in (
        Path(r"C:\Program Files\Git\usr\bin"),
        Path(r"C:\Program Files\Git\mingw64\bin"),
    ):
        candidate = base / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    return None


OPENSSL = _find_tool("openssl")


class GcmPycryptodomeCompatTest(unittest.TestCase):
    def test_matches_pycryptodome_across_parameter_grid(self) -> None:
        key = bytes((i * 13 + 7) % 256 for i in range(16))
        for nonce_len in (12, 8, 16, 60):
            nonce = bytes((i * 17 + 3) % 256 for i in range(nonce_len))
            cipher = GCM(key, nonce)
            auto_cipher = GCM(key) if nonce_len == 12 else None
            for pt_len in (0, 1, 15, 16, 17, 100):
                for aad_len in (0, 1, 16, 23):
                    with self.subTest(
                        nonce_len=nonce_len, pt_len=pt_len, aad_len=aad_len
                    ):
                        pt = bytes((i * 29 + 5) % 256 for i in range(pt_len))
                        aad = bytes((i * 31 + 1) % 256 for i in range(aad_len))

                        ours = cipher.encrypt(pt, aad)
                        self.assertEqual(ours[:nonce_len], nonce)

                        reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
                        reference.update(aad)
                        ref_ct, ref_tag = reference.encrypt_and_digest(pt)
                        expected = nonce + ref_ct + ref_tag
                        self.assertEqual(ours, expected)

                        self.assertEqual(cipher.decrypt(expected, aad), pt)
                        if auto_cipher is not None:
                            self.assertEqual(auto_cipher.decrypt(expected, aad), pt)

    def test_pycryptodome_can_decrypt_our_output(self) -> None:
        for nonce_len in (12, 8, 16):
            with self.subTest(nonce_len=nonce_len):
                key = bytes(range(16))
                nonce = bytes(range(nonce_len))
                pt = b"cross compatibility plaintext" * 4
                aad = b"cross compatibility aad"
                container = GCM(key, nonce).encrypt(pt, aad)
                ct = container[nonce_len:-16]
                tag = container[-16:]
                reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
                reference.update(aad)
                self.assertEqual(reference.decrypt_and_verify(ct, tag), pt)

    def test_our_decrypt_reads_pycryptodome_output(self) -> None:
        key = bytes(range(15, -1, -1))
        nonce = bytes(range(12))
        pt = b"reference produced plaintext"
        aad = b"reference aad"
        reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
        reference.update(aad)
        ct, tag = reference.encrypt_and_digest(pt)
        container = nonce + ct + tag
        self.assertEqual(GCM(key).decrypt(container, aad), pt)
        self.assertEqual(GCM(key, nonce).decrypt(container, aad), pt)


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class GcmOpensslCompatTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_dir.name)

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def test_openssl_gcm_encryption_compatibility(self) -> None:
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        aad = bytes.fromhex("aabbccddeeff001122334455")
        plaintext = b"Hello GCM world from CryptoCore"
        plain_path = self.tmp / "plain.bin"
        plain_path.write_bytes(plaintext)
        base_out = self.tmp / "base.bin"
        base = subprocess.run(
            [
                OPENSSL, "enc", "-aes-128-gcm",
                "-K", key.hex(), "-iv", nonce.hex(),
                "-in", str(plain_path), "-out", str(base_out),
            ],
            capture_output=True,
        )
        if base.returncode != 0:
            reason = base.stderr.decode(errors="replace").strip()
            self.skipTest(f"openssl enc does not support AEAD/GCM: {reason}")

        out_path = self.tmp / "openssl.bin"
        result = subprocess.run(
            [
                OPENSSL, "enc", "-aes-128-gcm",
                "-K", key.hex(), "-iv", nonce.hex(),
                "-aad", aad.hex(),
                "-in", str(plain_path), "-out", str(out_path),
            ],
            capture_output=True,
        )
        if result.returncode != 0:
            reason = result.stderr.decode(errors="replace").strip()
            self.skipTest(f"openssl enc does not support -aad with GCM: {reason}")

        ours = GCM(key, nonce).encrypt(plaintext, aad)
        ours_ct = ours[12:-16]
        ours_tag = ours[-16:].hex()
        openssl_out = out_path.read_bytes()
        if openssl_out == ours_ct + bytes.fromhex(ours_tag):
            return
        self.assertEqual(openssl_out, ours_ct)
        combined = result.stdout.decode(errors="replace") + result.stderr.decode(
            errors="replace"
        )
        tokens = re.findall(r"[0-9a-fA-F]{32}", combined)
        self.assertTrue(
            any(token.lower() == ours_tag for token in tokens),
            f"OpenSSL tag not found in output: {combined!r}",
        )


if __name__ == "__main__":
    unittest.main()
