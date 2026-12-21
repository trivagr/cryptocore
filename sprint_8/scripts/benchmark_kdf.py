"""Бенчмарк PBKDF2-HMAC-SHA256 для разных чисел итераций."""

from __future__ import annotations

import argparse
import hashlib
import time
from pathlib import Path

from sprint_7.src.kdf import pbkdf2_hmac_sha256

DEFAULT_ITERATIONS = (10000, 100000, 1000000)
DEFAULT_SALT_HEX = "73616c74"


def main() -> int:
    """Запустить бенчмарк PBKDF2 и вывести результаты."""
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--iterations",
        type=int,
        nargs="+",
        default=list(DEFAULT_ITERATIONS),
        help="iteration counts to benchmark",
    )
    parser.add_argument(
        "--password",
        default="password",
        help="password string",
    )
    parser.add_argument(
        "--salt",
        default=DEFAULT_SALT_HEX,
        help="salt as a hexadecimal string",
    )
    parser.add_argument(
        "--length",
        type=int,
        default=32,
        help="derived key length in bytes",
    )
    parser.add_argument(
        "--result-file",
        type=Path,
        default=None,
        help="write benchmark lines to this file",
    )
    args = parser.parse_args()

    password = args.password.encode("utf-8")
    salt = bytes.fromhex(args.salt)
    lines: list[str] = []

    def emit(text: str) -> None:
        """Вывести и сохранить строку результата."""
        print(text, flush=True)
        lines.append(text)

    emit(
        f"{'iterations':>12s} {'ours_s':>10s} {'iter/s':>12s} "
        f"{'hashlib_s':>10s} {'slowdown':>9s} match"
    )
    for iterations in args.iterations:
        started = time.perf_counter()
        ours = pbkdf2_hmac_sha256(password, salt, iterations, args.length)
        ours_time = time.perf_counter() - started
        started = time.perf_counter()
        reference = hashlib.pbkdf2_hmac(
            "sha256", password, salt, iterations, args.length
        )
        reference_time = time.perf_counter() - started
        emit(
            f"{iterations:12d} {ours_time:10.3f} "
            f"{iterations / ours_time:12.1f} {reference_time:10.4f} "
            f"{ours_time / reference_time:9.1f} {ours == reference}"
        )

    if args.result_file is not None:
        args.result_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
