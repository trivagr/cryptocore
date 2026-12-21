"""Проверка потокового хеширования большого файла против hashlib."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from sprint_4.src.hash.sha256 import SHA256
from sprint_4.src.hash.sha3_256 import SHA3_256

ALGORITHMS = {
    "sha256": (SHA256, "sha256"),
    "sha3-256": (SHA3_256, "sha3_256"),
}

CHUNK_SIZE = 65536
BLOCK = bytes((i * 31 + 7) % 256 for i in range(1024)) * 64


def hash_file(algorithm: str, path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Вычислить хеш файла реализацией проекта."""
    cls, _ = ALGORITHMS[algorithm]
    hasher = cls()
    with open(path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hash_worker(args: tuple[str, str]) -> tuple[str, str, float]:
    """Вычислить указанный алгоритм для файла в отдельном режиме."""
    algorithm, path = args
    start = time.perf_counter()
    digest = hash_file(algorithm, path)
    elapsed = time.perf_counter() - start
    return algorithm, digest, elapsed


def hashlib_file(path: str, algorithm: str) -> str:
    """Вычислить хеш файла через hashlib."""
    _, hashlib_name = ALGORITHMS[algorithm]
    hasher = hashlib.new(hashlib_name)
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
    """Запустить проверку хеширования большого файла."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-bytes", type=int, default=1_100_000_000)
    parser.add_argument("--file", type=Path, default=None)
    parser.add_argument("--result-file", type=Path, default=None)
    parser.add_argument("--algorithm", choices=tuple(ALGORITHMS), default=None)
    args = parser.parse_args()

    path = args.file or (Path(tempfile.gettempdir()) / "cryptocore_large_test.bin")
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
    if args.algorithm is not None:
        results = [hash_worker((args.algorithm, str(path)))]
    else:
        with ProcessPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(hash_worker, [(name, str(path)) for name in ALGORITHMS])
            )

    for algorithm, digest, elapsed in results:
        expected = hashlib_file(str(path), algorithm)
        emit(f"{algorithm}: our={digest}")
        emit(f"{algorithm}: hashlib={expected}")
        emit(
            f"{algorithm}: match={digest == expected} "
            f"time={elapsed:.2f}s speed={size / elapsed / 1e6:.3f} MB/s"
        )
    emit(f"total wall time: {time.perf_counter() - started:.2f}s")

    if args.result_file is not None:
        args.result_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
