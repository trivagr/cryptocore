"""Схема Encrypt-then-MAC: шифрование режимом блочного шифра и HMAC-SHA256."""

from __future__ import annotations

from hmac import compare_digest

from ..csprng import generate_random_bytes
from ..hash.sha256 import SHA256
from ..mac.hmac import HMAC
from ..models.cbc import cbc_decrypt, cbc_encrypt
from ..models.cfb import cfb_decrypt, cfb_encrypt
from ..models.common import AES128_KEY_SIZE, CryptoError
from ..models.ctr import ctr_decrypt, ctr_encrypt
from ..models.ofb import ofb_decrypt, ofb_encrypt
from . import AuthenticationError

_CIPHERS = {
    "ctr": (ctr_encrypt, ctr_decrypt),
    "cbc": (cbc_encrypt, cbc_decrypt),
    "cfb": (cfb_encrypt, cfb_decrypt),
    "ofb": (ofb_encrypt, ofb_decrypt),
}


class EncryptThenMAC:
    """Класс Encrypt-then-MAC с раздельными ключами шифрования и MAC."""
    tag_size = 32
    nonce_size = 16

    def __init__(
        self,
        master_key: bytes,
        cipher_mode: str = "ctr",
        nonce: bytes | None = None,
    ) -> None:
        """Инициализировать схему: вывести ключи K_e/K_m и задать nonce."""
        if not isinstance(master_key, (bytes, bytearray, memoryview)):
            raise TypeError("master_key must be bytes-like")
        master_key = bytes(master_key)
        if not master_key:
            raise CryptoError("master_key must not be empty")

        mode = cipher_mode.lower()
        if mode not in _CIPHERS:
            raise ValueError(f"unsupported cipher mode: {cipher_mode}")
        self.cipher_mode = mode
        self._encrypt_fn, self._decrypt_fn = _CIPHERS[mode]

        enc_hasher = SHA256()
        enc_hasher.update(master_key)
        enc_hasher.update(b"enc")
        self._enc_key = enc_hasher.digest()[:AES128_KEY_SIZE]

        mac_hasher = SHA256()
        mac_hasher.update(master_key)
        mac_hasher.update(b"mac")
        self._mac_key = mac_hasher.digest()

        if nonce is not None:
            nonce = bytes(nonce)
            if len(nonce) != self.nonce_size:
                raise CryptoError(
                    f"nonce must be {self.nonce_size} bytes, got {len(nonce)}"
                )
            self.nonce = nonce
        else:
            self.nonce = generate_random_bytes(self.nonce_size)

    def _compute_tag(self, ciphertext: bytes, aad: bytes) -> bytes:
        """Вычислить тег HMAC-SHA256(K_m, ciphertext || aad)."""
        hasher = HMAC(self._mac_key)
        hasher.update(ciphertext)
        hasher.update(aad)
        return hasher.digest()

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Зашифровать данные и вернуть ciphertext || tag (тег 32 байта)."""
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise TypeError("plaintext must be bytes-like")
        if not isinstance(aad, (bytes, bytearray, memoryview)):
            raise TypeError("aad must be bytes-like")
        plaintext = bytes(plaintext)
        aad = bytes(aad)
        ciphertext = self._encrypt_fn(plaintext, self._enc_key, self.nonce)
        tag = self._compute_tag(ciphertext, aad)
        return ciphertext + tag

    def decrypt(self, data: bytes, aad: bytes = b"") -> bytes:
        """Проверить тег и расшифровать данные; при ошибке поднять AuthenticationError."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        if not isinstance(aad, (bytes, bytearray, memoryview)):
            raise TypeError("aad must be bytes-like")
        data = bytes(data)
        aad = bytes(aad)
        if len(data) < self.tag_size:
            raise AuthenticationError(
                "Authentication failed: ciphertext is too short"
            )
        ciphertext = data[:-self.tag_size]
        tag = data[-self.tag_size:]
        expected = self._compute_tag(ciphertext, aad)
        if not compare_digest(expected, tag):
            raise AuthenticationError(
                "Authentication failed: ciphertext or AAD tampered"
            )
        return self._decrypt_fn(ciphertext, self._enc_key, self.nonce)
