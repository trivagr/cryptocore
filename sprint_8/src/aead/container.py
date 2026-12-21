"""Упаковка, разбор и файловый ввод-вывод GCM-контейнера nonce || ciphertext || tag."""

from __future__ import annotations

from pathlib import Path

from ..file_io import read_file, write_file_atomic
from . import AuthenticationError

GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
GCM_MIN_CONTAINER_SIZE = GCM_NONCE_SIZE + GCM_TAG_SIZE


def _as_bytes(value: bytes, name: str) -> bytes:
    """Проверить, что значение bytes-like, и вернуть bytes."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def pack_gcm_container(nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Собрать GCM-контейнер nonce (12 байт) || ciphertext || tag (16 байт)."""
    nonce = _as_bytes(nonce, "nonce")
    ciphertext = _as_bytes(ciphertext, "ciphertext")
    tag = _as_bytes(tag, "tag")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError(
            f"GCM nonce must be {GCM_NONCE_SIZE} bytes, got {len(nonce)}"
        )
    if len(tag) != GCM_TAG_SIZE:
        raise ValueError(f"GCM tag must be {GCM_TAG_SIZE} bytes, got {len(tag)}")
    return nonce + ciphertext + tag


def unpack_gcm_container(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Разобрать GCM-контейнер на nonce, ciphertext и tag."""
    data = _as_bytes(data, "data")
    if len(data) < GCM_MIN_CONTAINER_SIZE:
        raise AuthenticationError(
            "Authentication failed: data is too short "
            f"(need at least {GCM_MIN_CONTAINER_SIZE} bytes)"
        )
    nonce = data[:GCM_NONCE_SIZE]
    ciphertext = data[GCM_NONCE_SIZE:-GCM_TAG_SIZE]
    tag = data[-GCM_TAG_SIZE:]
    return nonce, ciphertext, tag


def read_gcm_file(path: str | Path) -> tuple[bytes, bytes, bytes]:
    """Прочитать и разобрать GCM-контейнер из файла."""
    return unpack_gcm_container(read_file(path))


def write_gcm_file(
    path: str | Path, nonce: bytes, ciphertext: bytes, tag: bytes
) -> None:
    """Атомарно записать GCM-контейнер в файл."""
    write_file_atomic(path, pack_gcm_container(nonce, ciphertext, tag))
