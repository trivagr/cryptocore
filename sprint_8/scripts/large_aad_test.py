"""Проверка потоковой обработки большого AAD в GCM против pycryptodome."""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from Crypto.Cipher import AES

from sprint_6.src.models.gcm import GCM

MIB = 1024 * 1024
KEY = bytes((i * 13 + 7) % 256 for i in range(16))
NONCE = bytes((i * 17 + 3) % 256 for i in range(12))
PLAINTEXT = b"large aad streaming test"


def aad_chunks(total_size: int, chunk_size: int, chunk: bytes):
    """Сгенерировать AAD чанками заданного размера."""
    remaining = total_size
    while remaining > 0:
        size = min(chunk_size, remaining)
        yield chunk if size == chunk_size else chunk[:size]
        remaining -= size


def main() -> int:
    """Запустить проверку большого AAD."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=int, default=1024)
    parser.add_argument("--chunk-kb", type=int, default=1024)
    parser.add_argument("--result-file", type=Path, default=None)
    parser.add_argument("--verify-decrypt", action="store_true")
    args = parser.parse_args()

    total_size = args.size_mb * MIB
    chunk_size = args.chunk_kb * 1024
    chunk = bytes((i * 31 + 7) % 256 for i in range(chunk_size))
    lines: list[str] = []

    def emit(text: str) -> None:
        """Вывести и сохранить строку результата."""
        print(text, flush=True)
        lines.append(text)

    emit(
        f"aad size: {total_size} bytes ({args.size_mb} MiB), "
        f"chunk size: {chunk_size} bytes ({args.chunk_kb} KiB), "
        f"chunks: {(total_size + chunk_size - 1) // chunk_size}"
    )

    started = time.perf_counter()
    ours = GCM(KEY, NONCE).encrypt(
        PLAINTEXT, aad_chunks(total_size, chunk_size, chunk)
    )
    our_elapsed = time.perf_counter() - started
    emit(
        f"our GCM encrypt: time={our_elapsed:.2f}s "
        f"speed={total_size / our_elapsed / MIB:.2f} MiB/s"
    )

    reference = AES.new(KEY, AES.MODE_GCM, nonce=NONCE)
    for piece in aad_chunks(total_size, chunk_size, chunk):
        reference.update(piece)
    ref_ct, ref_tag = reference.encrypt_and_digest(PLAINTEXT)
    match = ours[12:] == ref_ct + ref_tag
    emit(f"our ct+tag:  {ours[12:].hex()}")
    emit(f"ref ct+tag:  {(ref_ct + ref_tag).hex()}")
    emit(f"match={match}")

    if args.verify_decrypt:
        started = time.perf_counter()
        decrypted = GCM(KEY, NONCE).decrypt(
            ours, aad_chunks(total_size, chunk_size, chunk)
        )
        decrypt_elapsed = time.perf_counter() - started
        emit(
            f"our GCM decrypt: roundtrip={decrypted == PLAINTEXT} "
            f"time={decrypt_elapsed:.2f}s"
        )

    if args.result_file is not None:
        args.result_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if match else 1


if __name__ == "__main__":
    raise SystemExit(main())
