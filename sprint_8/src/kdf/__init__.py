"""Пакет KDF: PBKDF2, иерархия ключей и безопасный ввод/вывод ключей."""

from .hkdf import derive_key
from .key_io import (
    DEFAULT_SALT_BYTES,
    generate_salt,
    read_password,
    resolve_salt,
    wipe_bytes,
    write_key_file,
)
from .pbkdf2 import pbkdf2_hmac_sha256

__all__ = [
    "DEFAULT_SALT_BYTES",
    "derive_key",
    "generate_salt",
    "pbkdf2_hmac_sha256",
    "read_password",
    "resolve_salt",
    "wipe_bytes",
    "write_key_file",
]
