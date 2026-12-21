"""Бенчмарк пропускной способности AES-128 при шифровании и расшифровании."""

from __future__ import annotations

import argparse
import time

from sprint_8.src.csprng import generate_random_bytes
from sprint_8.src.iv import generate_iv
from sprint_8.src.models.cbc import cbc_decrypt, cbc_encrypt
from sprint_8.src.models.cfb import cfb_decrypt, cfb_encrypt
from sprint_8.src.models.ctr import ctr_decrypt, ctr_encrypt
from sprint_8.src.models.ecb import ecb_decrypt, ecb_encrypt
from sprint_8.src.models.gcm import GCM
from sprint_8.src.models.ofb import ofb_decrypt, ofb_encrypt

CLASSIC_MODES = (
    (
        "ecb",
        lambda data, key, iv: ecb_encrypt(data, key),
        lambda data, key, iv: ecb_decrypt(data, key),
    ),
    ("cbc", cbc_encrypt, cbc_decrypt),
    ("cfb", cfb_encrypt, cfb_decrypt),
    ("ofb", ofb_encrypt, ofb_decrypt),
    ("ctr", ctr_encrypt, ctr_decrypt),
)


def benchmark_mode(
    name: str,
    encrypt,
    decrypt,
    data: bytes,
    key: bytes,
    iv: bytes,
) -> tuple[float, float, bool]:
    """Замерить время шифрования/расшифрования режима и проверить round-trip."""
    started = time.perf_counter()
    ciphertext = encrypt(data, key, iv)
    encrypt_time = time.perf_counter() - started
    started = time.perf_counter()
    plaintext = decrypt(ciphertext, key, iv)
    decrypt_time = time.perf_counter() - started
    return encrypt_time, decrypt_time, plaintext == data


def benchmark_gcm(
    data: bytes, key: bytes, aad: bytes
) -> tuple[float, float, bool]:
    """Замерить время GCM-шифрования/расшифрования с AAD."""
    started = time.perf_counter()
    container = GCM(key).encrypt(data, aad)
    encrypt_time = time.perf_counter() - started
    started = time.perf_counter()
    plaintext = GCM(key).decrypt(container, aad)
    decrypt_time = time.perf_counter() - started
    return encrypt_time, decrypt_time, plaintext == data


def main() -> int:
    """Запустить бенчмарк AES и вывести таблицу пропускной способности."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-kb", type=int, default=32)
    args = parser.parse_args()

    size = args.size_kb * 1024
    data = bytes((i * 31 + 7) % 256 for i in range(size))
    key = generate_random_bytes(16)
    iv = generate_iv()
    aad = b"benchmark associated data"
    mib = size / (1024 * 1024)

    print(
        f"{'mode':6s} {'enc_s':>9s} {'dec_s':>9s} "
        f"{'enc MB/s':>10s} {'dec MB/s':>10s} roundtrip"
    )
    for name, encrypt, decrypt in CLASSIC_MODES:
        enc_time, dec_time, ok = benchmark_mode(
            name, encrypt, decrypt, data, key, iv
        )
        print(
            f"{name:6s} {enc_time:9.4f} {dec_time:9.4f} "
            f"{mib / enc_time:10.3f} {mib / dec_time:10.3f} {ok}"
        )
    enc_time, dec_time, ok = benchmark_gcm(data, key, aad)
    print(
        f"{'gcm':6s} {enc_time:9.4f} {dec_time:9.4f} "
        f"{mib / enc_time:10.3f} {mib / dec_time:10.3f} {ok}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
