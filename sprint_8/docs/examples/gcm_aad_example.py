"""Пример AEAD-шифрования GCM с associated data и обработкой отказа."""

from __future__ import annotations

from sprint_8.src.aead import AuthenticationError
from sprint_8.src.models.gcm import GCM

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
AAD = b"database_version_3.2"
PLAINTEXT = b"Secret message authenticated with associated data"


def main() -> None:
    """Показать успешное расшифрование и отказ при неверном AAD."""
    container = GCM(KEY).encrypt(PLAINTEXT, AAD)
    print(f"nonce={container[:12].hex()}")
    print(f"ciphertext_and_tag_len={len(container) - 12}")

    decrypted = GCM(KEY).decrypt(container, AAD)
    print(f"decrypt_ok={decrypted == PLAINTEXT}")

    try:
        GCM(KEY).decrypt(container, b"wrong_aad")
    except AuthenticationError as exc:
        print(f"wrong_aad_rejected=True ({exc})")


if __name__ == "__main__":
    main()
