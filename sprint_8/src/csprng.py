"""Криптографически стойкая генерация случайных байтов через os.urandom."""

from __future__ import annotations

import os

from .models.common import CryptoError


class CSPRNGError(CryptoError):
    """Не удалось получить криптографически стойкие случайные байты."""


def generate_random_bytes(num_bytes: int) -> bytes:

    """Вернуть num_bytes случайных байт из системного CSPRNG."""
    if not isinstance(num_bytes, int) or num_bytes < 0:
        raise ValueError(f"num_bytes must be a non-negative integer, got {num_bytes!r}")
    try:
        return os.urandom(num_bytes)
    except OSError as exc:
        raise CSPRNGError(
            f"failed to generate {num_bytes} random bytes: {exc}"
        ) from exc
