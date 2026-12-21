"""Бенчмарк SHA-256/SHA3-256 против hashlib."""

from __future__ import annotations

import hashlib
import tempfile
import time
from pathlib import Path

from sprint_4.src.hash.sha256 import SHA256
from sprint_4.src.hash.sha3_256 import SHA3_256

ALGORITHMS = (
    ("sha256", SHA256, "sha256"),
    ("sha3-256", SHA3_256, "sha3_256"),
)
SIZES = (1024, 64 * 1024, 1024 * 1024, 8 * 1024 * 1024)
CHUNK_SIZE = 8192


def hash_ours(cls, path: Path) -> str:
    """Вычислить хеш файла реализацией проекта."""
    hasher = cls()
    with open(path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hash_reference(name: str, path: Path) -> str:
    """Вычислить хеш файла через hashlib."""
    hasher = hashlib.new(name)
    with open(path, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def main() -> int:
    """Запустить бенчмарк хеш-функций."""
    tmp = Path(tempfile.mkdtemp(prefix="cryptocore_bench_"))
    print(
        f"{'algorithm':10s} {'size':>10s} {'ours_s':>10s} {'hashlib_s':>10s} "
        f"{'ours MB/s':>10s} {'slowdown':>9s} match"
    )
    for size in SIZES:
        base = bytes((i * 17) % 256 for i in range(1024))
        data = (base * (size // len(base) + 1))[:size]
        path = tmp / f"bench_{size}.bin"
        path.write_bytes(data)
        for name, cls, ref_name in ALGORITHMS:
            started = time.perf_counter()
            digest = hash_ours(cls, path)
            ours_time = time.perf_counter() - started
            started = time.perf_counter()
            expected = hash_reference(ref_name, path)
            ref_time = time.perf_counter() - started
            print(
                f"{name:10s} {size:10d} {ours_time:10.3f} {ref_time:10.4f} "
                f"{size / ours_time / 1e6:10.3f} {ours_time / ref_time:9.1f} "
                f"{digest == expected}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
