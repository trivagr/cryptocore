"""Проверка потокового HMAC-SHA256 на большом файле против hmac/hashlib."""

from __future__ import annotations

import argparse
import hashlib
import hmac as stdlib_hmac
import tempfile
import time
from pathlib import Path

from sprint_5.src.mac.hmac import HMAC

CHUNK_SIZE = 65536
BLOCK = bytes((i * 31 + 7) % 256 for i in range(1024)) * 64
KEY = bytes(range(32))


def hmac_ours(path: str) -> str:
    """Вычислить HMAC файла реализацией проекта."""
    hasher = HMAC(KEY)
    with open(path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hmac_reference(path: str) -> str:
    """Вычислить HMAC файла стандартной библиотекой."""
    hasher = stdlib_hmac.new(KEY, digestmod=hashlib.sha256)
    with open(path, "rb") as file:
        while True:
            chunk = file.read(1 << 20)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def create_file(path: Path, size: int) -> None:
    """Создать тестовый файл заданного размера."""
    with open(path, "wb") as file:
        remaining = size
        while remaining > 0:
            chunk = BLOCK[:min(len(BLOCK), remaining)]
            file.write(chunk)
            remaining -= len(chunk)


def main() -> int:
    """Запустить проверку HMAC на большом файле."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-bytes", type=int, default=1_100_000_000)
    parser.add_argument("--file", type=Path, default=None)
    parser.add_argument("--result-file", type=Path, default=None)
    args = parser.parse_args()

    path = args.file or (Path(tempfile.gettempdir()) / "cryptocore_large_hmac_test.bin")
    lines: list[str] = []

    def emit(text: str) -> None:
        """Вывести и сохранить строку результата."""
        print(text, flush=True)
        lines.append(text)

    started = time.perf_counter()
    create_file(path, args.size_bytes)
    size = path.stat().st_size
    emit(f"created {path} ({size} bytes) in {time.perf_counter() - started:.2f}s")

    started = time.perf_counter()
    our = hmac_ours(str(path))
    elapsed = time.perf_counter() - started
    expected = hmac_reference(str(path))
    emit(f"hmac-sha256: our={our}")
    emit(f"hmac-sha256: hmac={expected}")
    emit(
        f"hmac-sha256: match={our == expected} "
        f"time={elapsed:.2f}s speed={size / elapsed / 1e6:.3f} MB/s"
    )

    if args.result_file is not None:
        args.result_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
