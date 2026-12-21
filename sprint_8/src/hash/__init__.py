"""Пакет хеш-функций: фабрика и форматирование строки дайджеста."""

from __future__ import annotations

from .sha256 import SHA256
from .sha3_256 import SHA3_256

SUPPORTED_ALGORITHMS = ("sha256", "sha3-256")

_HASH_CLASSES = {
    "sha256": SHA256,
    "sha3-256": SHA3_256,
}


def create_hash(algorithm: str):
    """Создать объект хеш-функции по имени алгоритма."""
    return _HASH_CLASSES[algorithm]()


def format_digest_line(digest_hex: str, input_name: str) -> str:
    """Сформировать строку дайджеста в формате <HEX>  <INPUT>."""
    return f"{digest_hex.lower()}  {input_name}"
