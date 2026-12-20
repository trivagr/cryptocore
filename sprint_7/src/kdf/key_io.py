from __future__ import annotations

import os
from pathlib import Path

from ..file_io import read_file, write_file_atomic


def read_password(
    password: str | None = None,
    password_file: str | Path | None = None,
    password_env: str | None = None,
) -> bytearray:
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


def wipe_bytes(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


def write_key_file(path: str | Path, key: bytes) -> None:
    write_file_atomic(path, bytes(key))
