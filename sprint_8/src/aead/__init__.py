"""Пакет AEAD: ошибка аутентификации и вспомогательные функции."""

from __future__ import annotations

from ..models.common import CryptoError


class AuthenticationError(CryptoError):
    """Исключение при неудачной проверке аутентификации (GCM/ETM)."""
    pass


from .encrypt_then_mac import EncryptThenMAC
from .container import (
    GCM_MIN_CONTAINER_SIZE,
    GCM_NONCE_SIZE,
    GCM_TAG_SIZE,
    pack_gcm_container,
    read_gcm_file,
    unpack_gcm_container,
    write_gcm_file,
)

__all__ = [
    "AuthenticationError",
    "EncryptThenMAC",
    "GCM_MIN_CONTAINER_SIZE",
    "GCM_NONCE_SIZE",
    "GCM_TAG_SIZE",
    "pack_gcm_container",
    "read_gcm_file",
    "unpack_gcm_container",
    "write_gcm_file",
]
