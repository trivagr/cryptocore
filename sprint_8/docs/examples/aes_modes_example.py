"""Пример шифрования и расшифрования файла в классических режимах AES-128."""

from __future__ import annotations

from sprint_8.src.iv import generate_iv, prepend_iv, split_iv
from sprint_8.src.models.cbc import cbc_decrypt, cbc_encrypt
from sprint_8.src.models.ctr import ctr_decrypt, ctr_encrypt
from sprint_8.src.models.ecb import ecb_decrypt, ecb_encrypt

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
PLAINTEXT = b"CryptoCore AES modes example"


def run_ecb() -> bytes:
    """Проверить полный цикл ECB с PKCS#7."""
    ciphertext = ecb_encrypt(PLAINTEXT, KEY)
    return ecb_decrypt(ciphertext, KEY)


def run_cbc() -> bytes:
    """Проверить полный цикл CBC с случайным IV в начале контейнера."""
    iv = generate_iv()
    container = prepend_iv(iv, cbc_encrypt(PLAINTEXT, KEY, iv))
    extracted_iv, ciphertext = split_iv(container)
    return cbc_decrypt(ciphertext, KEY, extracted_iv)


def run_ctr() -> bytes:
    """Проверить полный цикл потокового режима CTR."""
    iv = generate_iv()
    ciphertext = ctr_encrypt(PLAINTEXT, KEY, iv)
    return ctr_decrypt(ciphertext, KEY, iv)


def main() -> None:
    """Запустить примеры и вывести результат проверки."""
    for name, func in (("ecb", run_ecb), ("cbc", run_cbc), ("ctr", run_ctr)):
        result = func()
        print(f"{name}: roundtrip={result == PLAINTEXT}")


if __name__ == "__main__":
    main()
