"""Безопасный ввод пароля, генерация salt, затирание памяти и запись сырого ключа."""

from __future__ import annotations

import os
from pathlib import Path

from ..csprng import generate_random_bytes
from ..file_io import read_file, write_file_atomic

DEFAULT_SALT_BYTES = 16


def read_password(
    password: str | None = None,
    password_file: str | Path | None = None,
    password_env: str | None = None,
) -> bytearray:
    """Прочитать пароль ровно из одного источника в изменяемый bytearray."""
    sources = sum(
        value is not None
        for value in (password, password_file, password_env)
    )
    if sources != 1:
        raise ValueError("exactly one password source must be specified")

    if password is not None:
        return bytearray(password.encode("utf-8"))

    if password_file is not None:
        data = read_file(password_file)
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]
        return bytearray(data)

    environment_value = os.environ.get(password_env)
    if environment_value is None:
        raise ValueError(
            f"environment variable is not set: {password_env}"
        )
    return bytearray(environment_value.encode("utf-8"))


def generate_salt(size: int = DEFAULT_SALT_BYTES) -> bytes:
    """Сгенерировать случайный salt заданного размера через CSPRNG."""
    if isinstance(size, bool) or not isinstance(size, int):
        raise TypeError("salt size must be an integer")
    if size < 1:
        raise ValueError("salt size must be at least 1")
    return generate_random_bytes(size)


def resolve_salt(salt: bytes | None) -> bytes:
    """Вернуть явный salt или сгенерировать случайный 16-байтный."""
    if salt is None:
        return generate_salt(DEFAULT_SALT_BYTES)
    if not isinstance(salt, (bytes, bytearray, memoryview)):
        raise TypeError("salt must be bytes-like or None")
    return bytes(salt)


def wipe_bytes(buffer: bytearray) -> None:
    """Затереть содержимое bytearray нулями на месте."""
    for index in range(len(buffer)):
        buffer[index] = 0


def write_key_file(path: str | Path, key: bytes) -> None:
    """Атомарно записать сырые байты ключа в файл."""
    write_file_atomic(path, bytes(key))
